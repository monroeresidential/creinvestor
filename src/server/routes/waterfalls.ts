import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { formatCentsDecimal, isValidCalendarDate, serializeCsv } from "@server/security/csv";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { scheduleSignedWebhooks } from "@server/security/webhooks";
import {
  type PrefRatePeriod,
  runWaterfallCalculation,
  type WaterfallHoldingInput,
  type WaterfallTier,
} from "@server/waterfall/engine";

const gpSplitPartnerSchema = z.object({
  label: z.string().trim().min(1).max(100),
  shareBps: z.number().int().min(1).max(10_000),
});

const gpSplitsSchema = z
  .array(gpSplitPartnerSchema)
  .min(1)
  .max(20)
  .refine(
    (splits) => splits.reduce((s, p) => s + p.shareBps, 0) === 10_000,
    "gpSplits shareBps must sum to exactly 10000"
  )
  .optional();

const tierSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("preferred_return"),
    rateBps: z.number().int().min(1).max(100_000),
    offeringClassId: z.string().uuid().nullable().optional(),
    label: z.string().trim().max(120).optional(),
  }),
  z.object({
    type: z.literal("return_of_capital"),
    offeringClassId: z.string().uuid().nullable().optional(),
    label: z.string().trim().max(120).optional(),
  }),
  z.object({
    type: z.literal("gp_catch_up"),
    catchUpShareBps: z.number().int().min(1).max(10_000),
    targetGpShareBps: z.number().int().min(1).max(9_999),
    gpSplits: gpSplitsSchema,
    label: z.string().trim().max(120).optional(),
  }),
  z.object({
    type: z.literal("split_hurdle"),
    lpShareBps: z.number().int().min(0).max(10_000),
    gpShareBps: z.number().int().min(0).max(10_000),
    hurdleIrrBps: z.number().int().min(1).max(100_000).nullable().optional(),
    hurdleEquityMultipleBps: z.number().int().min(10_001).max(500_000).nullable().optional(),
    gpSplits: gpSplitsSchema,
    label: z.string().trim().max(120).optional(),
  }),
  z.object({
    type: z.literal("residual_split"),
    lpShareBps: z.number().int().min(0).max(10_000),
    gpShareBps: z.number().int().min(0).max(10_000),
    gpSplits: gpSplitsSchema,
    label: z.string().trim().max(120).optional(),
  }),
]);

const createModelSchema = z
  .object({
    offeringId: z.string().uuid(),
    effectiveFrom: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .refine(isValidCalendarDate, "Invalid calendar date"),
    mode: z.enum(["european", "american"]).default("european"),
    dayCount: z.enum(["actual_365", "30_360"]).default("actual_365"),
    compounding: z.enum(["simple", "annual", "quarterly"]).default("simple"),
    tiers: z.array(tierSchema).min(1).max(20),
  })
  .superRefine((val, ctx) => {
    for (let i = 0; i < val.tiers.length; i++) {
      const t = val.tiers[i]!;
      if (t.type === "gp_catch_up" && t.catchUpShareBps <= t.targetGpShareBps) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Tier ${i}: catchUpShareBps must be greater than targetGpShareBps`,
        });
      }
      if (
        (t.type === "split_hurdle" || t.type === "residual_split") &&
        t.lpShareBps + t.gpShareBps !== 10_000
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Tier ${i}: lpShareBps + gpShareBps must equal 10000`,
        });
      }
    }
  });

const createRunSchema = z.object({
  offeringId: z.string().uuid(),
  waterfallModelId: z.string().uuid().optional(),
  asOfDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(isValidCalendarDate, "Invalid calendar date"),
  distributableCents: z.number().int().positive().max(100_000_000_000),
});

export function createWaterfallRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // List waterfall model versions (optionally filtered by offeringId)
  router.get("/models", enforceManifestPolicy("GET /api/waterfalls/models"), async (c) => {
    const db = primaryDb(c.env.DB);
    const offeringId = new URL(c.req.url).searchParams.get("offeringId")?.trim() || null;
    const where = offeringId ? "WHERE wm.offering_id = ?1" : "";
    const binds = offeringId ? [offeringId] : [];
    const { results } = await db
      .prepare(
        `SELECT wm.*, o.name AS offering_name
         FROM waterfall_models wm
         INNER JOIN offerings o ON o.id = wm.offering_id
         ${where}
         ORDER BY wm.offering_id ASC, wm.version DESC LIMIT 200`
      )
      .bind(...binds)
      .all<{ tiers_json: string; [key: string]: unknown }>();

    return c.json({
      models: results.map((r) => ({
        ...r,
        tiers: JSON.parse(r.tiers_json) as WaterfallTier[],
      })),
    });
  });

  // Create a new versioned waterfall model (supports mid-fund parameter versioning without mutating history!)
  router.post("/models", enforceManifestPolicy("POST /api/waterfalls/models"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createModelSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid waterfall model payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const offering = await db
      .prepare("SELECT id FROM offerings WHERE id = ?1")
      .bind(parsed.data.offeringId)
      .first<{ id: string }>();
    if (!offering) return c.json({ error: "Offering not found" }, 404);

    // Validate any referenced offeringClassId belongs to this offering
    const classIds = [
      ...new Set(
        parsed.data.tiers
          .map((t) => ("offeringClassId" in t ? t.offeringClassId : null))
          .filter((id): id is string => Boolean(id))
      ),
    ];
    for (const cid of classIds) {
      const cls = await db
        .prepare("SELECT id FROM offering_classes WHERE id = ?1 AND offering_id = ?2")
        .bind(cid, parsed.data.offeringId)
        .first<{ id: string }>();
      if (!cls) {
        return c.json({ error: `Offering class ${cid} does not belong to this offering` }, 400);
      }
    }

    const maxVerRow = await db
      .prepare("SELECT COALESCE(MAX(version), 0) AS max_ver FROM waterfall_models WHERE offering_id = ?1")
      .bind(parsed.data.offeringId)
      .first<{ max_ver: number }>();
    const nextVersion = (maxVerRow?.max_ver ?? 0) + 1;
    const modelId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    try {
      await db
        .prepare(
          `INSERT INTO waterfall_models (
             id, offering_id, version, effective_from, mode, day_count, compounding,
             tiers_json, created_by_user_id, created_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
        )
        .bind(
          modelId,
          parsed.data.offeringId,
          nextVersion,
          parsed.data.effectiveFrom,
          parsed.data.mode,
          parsed.data.dayCount,
          parsed.data.compounding,
          JSON.stringify(parsed.data.tiers),
          principal.userId,
          nowIso
        )
        .run();
    } catch (err) {
      if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
        return c.json({ error: "A newer waterfall model version was created concurrently; please retry" }, 409);
      }
      throw err;
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "waterfall.model_created",
      targetType: "waterfall_model",
      targetId: modelId,
      metadata: {
        offeringId: parsed.data.offeringId,
        version: nextVersion,
        effectiveFrom: parsed.data.effectiveFrom,
        mode: parsed.data.mode,
      },
    });

    return c.json({ ok: true, id: modelId, version: nextVersion }, 201);
  });

  // List waterfall calculation runs
  router.get("/runs", enforceManifestPolicy("GET /api/waterfalls/runs"), async (c) => {
    const db = primaryDb(c.env.DB);
    const offeringId = new URL(c.req.url).searchParams.get("offeringId")?.trim() || null;
    const where = offeringId ? "WHERE wr.offering_id = ?1" : "";
    const binds = offeringId ? [offeringId] : [];
    const { results } = await db
      .prepare(
        `SELECT wr.*, o.name AS offering_name, wm.version AS model_version, wm.mode AS model_mode
         FROM waterfall_runs wr
         INNER JOIN offerings o ON o.id = wr.offering_id
         INNER JOIN waterfall_models wm ON wm.id = wr.waterfall_model_id
         ${where}
         ORDER BY wr.created_at DESC LIMIT 200`
      )
      .bind(...binds)
      .all();

    return c.json({ runs: results });
  });

  // Execute a waterfall calculation run (persisted as draft; finalize locks it immutably!)
  router.post("/runs", enforceManifestPolicy("POST /api/waterfalls/runs"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createRunSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid waterfall run payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    // Resolve explicit model OR the latest version whose `effective_from <= asOfDate` (mid-fund parameter versioning!)
    const model = parsed.data.waterfallModelId
      ? await db
          .prepare("SELECT * FROM waterfall_models WHERE id = ?1 AND offering_id = ?2")
          .bind(parsed.data.waterfallModelId, parsed.data.offeringId)
          .first<{
            id: string;
            version: number;
            effective_from: string;
            mode: "european" | "american";
            day_count: "actual_365" | "30_360";
            compounding: "simple" | "annual" | "quarterly";
            tiers_json: string;
          }>()
      : await db
          .prepare(
            `SELECT * FROM waterfall_models
             WHERE offering_id = ?1 AND effective_from <= ?2
             ORDER BY effective_from DESC, version DESC LIMIT 1`
          )
          .bind(parsed.data.offeringId, parsed.data.asOfDate)
          .first<{
            id: string;
            version: number;
            effective_from: string;
            mode: "european" | "american";
            day_count: "actual_365" | "30_360";
            compounding: "simple" | "annual" | "quarterly";
            tiers_json: string;
          }>();

    if (!model) {
      return c.json({ error: "No effective waterfall model found for this offering and date" }, 404);
    }
    if (model.effective_from > parsed.data.asOfDate) {
      return c.json(
        { error: `Selected waterfall model v${model.version} is not effective until ${model.effective_from}` },
        400
      );
    }

    const [
      { results: holdingRows },
      { results: txRows },
      { results: allEffectiveModels },
      priorGpTotalRow,
      { results: priorGpByHoldingRows },
      { results: heldBatchItems },
    ] = await Promise.all([
      db
        .prepare(
          `SELECT h.id, h.profile_id, h.offering_class_id, h.committed_cents, h.funded_cents,
                  p.profile_name, p.legal_name
           FROM holdings h
           INNER JOIN investor_profiles p ON p.id = h.profile_id
           WHERE h.offering_id = ?1 AND h.status IN ('committed', 'active')
           ORDER BY h.id ASC`
        )
        .bind(parsed.data.offeringId)
        .all<{
          id: string;
          profile_id: string;
          offering_class_id: string | null;
          committed_cents: number;
          funded_cents: number;
          profile_name: string;
          legal_name: string;
        }>(),
      db
        .prepare(
          `SELECT t.holding_id, t.tx_type, t.amount_cents, t.funded_delta_cents, t.effective_date
           FROM transactions t
           INNER JOIN holdings h ON h.id = t.holding_id
           WHERE h.offering_id = ?1 AND t.status = 'posted'
           ORDER BY t.effective_date ASC, t.created_at ASC`
        )
        .bind(parsed.data.offeringId)
        .all<{
          holding_id: string;
          tx_type: "contribution" | "distribution" | "return_of_capital" | "fee" | "adjustment";
          amount_cents: number;
          funded_delta_cents: number;
          effective_date: string;
        }>(),
      db
        .prepare(
          `SELECT version, effective_from, day_count, compounding, tiers_json
           FROM waterfall_models
           WHERE offering_id = ?1 AND effective_from <= ?2 AND version <= ?3
           ORDER BY effective_from ASC, version ASC`
        )
        .bind(parsed.data.offeringId, parsed.data.asOfDate, model.version)
        .all<{
          version: number;
          effective_from: string;
          day_count: "actual_365" | "30_360";
          compounding: "simple" | "annual" | "quarterly";
          tiers_json: string;
        }>(),
      db
        .prepare(
          `SELECT COALESCE(SUM(wr.total_gp_cents), 0) AS prior_gp_cents
           FROM waterfall_runs wr
           INNER JOIN distribution_batches db ON db.waterfall_run_id = wr.id
           WHERE wr.offering_id = ?1
             AND wr.status = 'finalized'
             AND db.status = 'executed'
             AND db.effective_date <= ?2`
        )
        .bind(parsed.data.offeringId, parsed.data.asOfDate)
        .first<{ prior_gp_cents: number }>(),
      db
        .prepare(
          `SELECT wa.holding_id, COALESCE(SUM(wa.amount_cents), 0) AS gp_cents
           FROM waterfall_allocations wa
           INNER JOIN waterfall_runs wr ON wr.id = wa.run_id
           INNER JOIN distribution_batches db ON db.waterfall_run_id = wr.id
           WHERE wr.offering_id = ?1
             AND wr.status = 'finalized'
             AND db.status = 'executed'
             AND db.effective_date <= ?2
             AND wa.recipient_role IN ('gp', 'co_gp')
             AND wa.holding_id IS NOT NULL
           GROUP BY wa.holding_id`
        )
        .bind(parsed.data.offeringId, parsed.data.asOfDate)
        .all<{ holding_id: string; gp_cents: number }>(),
      db
        .prepare(
          `SELECT bi.holding_id, bi.amount_cents, bi.roc_cents, db.effective_date
           FROM distribution_batch_items bi
           INNER JOIN distribution_batches db ON db.id = bi.batch_id
           WHERE db.offering_id = ?1
             AND db.status = 'executed'
             AND db.effective_date <= ?2
             AND bi.status = 'held_fraud_control'`
        )
        .bind(parsed.data.offeringId, parsed.data.asOfDate)
        .all<{
          holding_id: string;
          amount_cents: number;
          roc_cents: number;
          effective_date: string;
        }>(),
    ]);

    if (holdingRows.length === 0) {
      return c.json({ error: "No active or committed holdings found for this offering" }, 400);
    }

    // Build piecewise preferred-return schedules per class across ALL effective mid-fund model versions (S4).
    // Versions that omit a preferred_return tier for a class emit an explicit `rateBps: 0` period so adding
    // or removing a pref mid-fund NEVER applies retroactively or keeps accruing after removal!
    const latestModelByDate = new Map<string, (typeof allEffectiveModels)[number]>();
    for (const m of allEffectiveModels) {
      latestModelByDate.set(m.effective_from, m);
    }
    const orderedModels = [...latestModelByDate.values()].sort((a, b) =>
      a.effective_from < b.effective_from ? -1 : a.effective_from > b.effective_from ? 1 : 0
    );
    const parsedModelTiers = orderedModels.map((m) => ({
      model: m,
      tiers: JSON.parse(m.tiers_json) as WaterfallTier[],
    }));
    const allPrefKeys = new Set<string>(["*"]);
    for (const h of holdingRows) {
      if (h.offering_class_id) allPrefKeys.add(h.offering_class_id);
    }
    for (const entry of parsedModelTiers) {
      for (const t of entry.tiers) {
        if (t.type === "preferred_return") {
          allPrefKeys.add(t.offeringClassId ?? "*");
        }
      }
    }
    const prefRateSchedulesByClass = new Map<string, PrefRatePeriod[]>();
    for (const key of allPrefKeys) {
      const periods: PrefRatePeriod[] = [];
      for (const { model: m, tiers: mTiers } of parsedModelTiers) {
        const exactMatch = mTiers.find(
          (t): t is Extract<WaterfallTier, { type: "preferred_return" }> =>
            t.type === "preferred_return" && (t.offeringClassId ?? "*") === key
        );
        // If switching between class-specific and all-classes pref versions, fall back to the version's all-classes `"*"` pref!
        const fallbackAllClasses =
          !exactMatch && key !== "*"
            ? mTiers.find(
                (t): t is Extract<WaterfallTier, { type: "preferred_return" }> =>
                  t.type === "preferred_return" && !t.offeringClassId
              )
            : undefined;
        const match = exactMatch ?? fallbackAllClasses;
        periods.push({
          effectiveFrom: m.effective_from,
          rateBps: match ? match.rateBps : 0,
          compounding: m.compounding,
          dayCount: m.day_count,
        });
      }
      prefRateSchedulesByClass.set(key, periods);
    }

    const txByHolding = new Map<string, typeof txRows>();
    const futureFundedDeltaByHolding = new Map<string, number>();
    for (const tx of txRows) {
      if (tx.effective_date > parsed.data.asOfDate) {
        futureFundedDeltaByHolding.set(
          tx.holding_id,
          (futureFundedDeltaByHolding.get(tx.holding_id) ?? 0) + tx.funded_delta_cents
        );
        continue;
      }
      const list = txByHolding.get(tx.holding_id) ?? [];
      list.push(tx);
      txByHolding.set(tx.holding_id, list);
    }

    const heldByHolding = new Map<string, typeof heldBatchItems>();
    for (const hi of heldBatchItems) {
      const list = heldByHolding.get(hi.holding_id) ?? [];
      list.push(hi);
      heldByHolding.set(hi.holding_id, list);
    }

    const priorGpByHolding = new Map<string, number>();
    for (const row of priorGpByHoldingRows) {
      priorGpByHolding.set(row.holding_id, row.gp_cents);
    }

    const holdingInputs: WaterfallHoldingInput[] = holdingRows.map((h) => {
      const hTxs = txByHolding.get(h.id) ?? [];
      const hHeld = heldByHolding.get(h.id) ?? [];
      const asOfNetFundedCents = Math.max(0, h.funded_cents - (futureFundedDeltaByHolding.get(h.id) ?? 0));

      let priorDist = 0;
      let priorRocFromLedger = 0;

      const cashflows = hTxs.map((tx) => {
        if (tx.tx_type === "distribution") {
          priorDist += Math.abs(tx.amount_cents);
        } else if (tx.tx_type === "return_of_capital") {
          priorRocFromLedger += Math.abs(tx.amount_cents);
          priorDist += Math.abs(tx.amount_cents);
        }
        const signed =
          tx.tx_type === "contribution"
            ? -Math.abs(tx.amount_cents)
            : tx.tx_type === "distribution" || tx.tx_type === "return_of_capital"
              ? Math.abs(tx.amount_cents)
              : tx.tx_type === "adjustment" && tx.funded_delta_cents !== 0
                ? -tx.funded_delta_cents
                : 0;
        return { date: tx.effective_date, amountCents: signed, txType: tx.tx_type };
      });

      // B1 + Should-Fix #2: Gross contributed capital as of `asOfDate` equals net funded + prior ledger ROC.
      // Because `holdings.funded_cents` is ONLY mutated via posted ledger transactions (including negative
      // `adjustment` corrections), `asOfNetFundedCents + priorRocFromLedger` is exact and respects adjustments!
      const grossContributedCents = Math.max(0, asOfNetFundedCents + priorRocFromLedger);

      // B2: Include executed-but-fraud-held distribution batch items as prior ROC / prior distributions!
      let priorRocTotal = priorRocFromLedger;
      for (const hi of hHeld) {
        const heldRoc = Math.min(hi.roc_cents, hi.amount_cents);
        const heldProfit = Math.max(0, hi.amount_cents - heldRoc);
        if (heldRoc > 0) {
          priorRocTotal += heldRoc;
          priorDist += heldRoc;
          cashflows.push({
            date: hi.effective_date,
            amountCents: heldRoc,
            txType: "return_of_capital",
          });
        }
        if (heldProfit > 0) {
          priorDist += heldProfit;
          cashflows.push({
            date: hi.effective_date,
            amountCents: heldProfit,
            txType: "distribution",
          });
        }
      }

      return {
        holdingId: h.id,
        profileId: h.profile_id,
        recipientLabel: h.legal_name || h.profile_name,
        offeringClassId: h.offering_class_id,
        committedCents: h.committed_cents,
        fundedCents: grossContributedCents,
        priorDistributionsCents: priorDist,
        priorRocCents: priorRocTotal,
        priorGpPromoteCents: priorGpByHolding.get(h.id) ?? 0,
        cashflows,
      };
    });

    const tiers = JSON.parse(model.tiers_json) as WaterfallTier[];
    const calc = runWaterfallCalculation({
      distributableCents: parsed.data.distributableCents,
      asOfDate: parsed.data.asOfDate,
      model: {
        mode: model.mode,
        dayCount: model.day_count,
        compounding: model.compounding,
        tiers,
      },
      holdings: holdingInputs,
      priorGpPromoteCents: priorGpTotalRow?.prior_gp_cents ?? 0,
      prefRateSchedulesByClass,
    });

    const runId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const stmts: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO waterfall_runs (
             id, offering_id, waterfall_model_id, as_of_date, distributable_cents,
             status, total_lp_cents, total_gp_cents, summary_json, created_by_user_id, created_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, 'draft', ?6, ?7, ?8, ?9, ?10)`
        )
        .bind(
          runId,
          parsed.data.offeringId,
          model.id,
          parsed.data.asOfDate,
          calc.distributableCents,
          calc.totalLpCents,
          calc.totalGpCents,
          JSON.stringify(calc.tierSummaries),
          principal.userId,
          nowIso
        ),
    ];

    for (const a of calc.allocations) {
      stmts.push(
        db
          .prepare(
            `INSERT INTO waterfall_allocations (
               id, run_id, holding_id, profile_id, recipient_role, recipient_label,
               tier_index, tier_type, amount_cents, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
          )
          .bind(
            crypto.randomUUID(),
            runId,
            a.holdingId,
            a.profileId,
            a.recipientRole,
            a.recipientLabel,
            a.tierIndex,
            a.tierType,
            a.amountCents,
            nowIso
          )
      );
    }

    await db.batch(stmts);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "waterfall.run_calculated",
      targetType: "waterfall_run",
      targetId: runId,
      metadata: {
        offeringId: parsed.data.offeringId,
        modelId: model.id,
        modelVersion: model.version,
        distributableCents: calc.distributableCents,
        totalLpCents: calc.totalLpCents,
        totalGpCents: calc.totalGpCents,
      },
    });

    return c.json(
      {
        ok: true,
        id: runId,
        modelId: model.id,
        modelVersion: model.version,
        status: "draft",
        ...calc,
      },
      201
    );
  });

  // Get single waterfall run with all allocations
  router.get("/runs/:runId", enforceManifestPolicy("GET /api/waterfalls/runs/:runId"), async (c) => {
    const runId = c.req.param("runId");
    const db = primaryDb(c.env.DB);
    const run = await db
      .prepare(
        `SELECT wr.*, o.name AS offering_name, wm.version AS model_version, wm.mode AS model_mode
         FROM waterfall_runs wr
         INNER JOIN offerings o ON o.id = wr.offering_id
         INNER JOIN waterfall_models wm ON wm.id = wr.waterfall_model_id
         WHERE wr.id = ?1`
      )
      .bind(runId)
      .first<{ summary_json: string; [key: string]: unknown }>();
    if (!run) return c.json({ error: "Waterfall run not found" }, 404);

    const { results: allocations } = await db
      .prepare(
        `SELECT wa.*, oc.name AS offering_class_name
         FROM waterfall_allocations wa
         LEFT JOIN holdings h ON h.id = wa.holding_id
         LEFT JOIN offering_classes oc ON oc.id = h.offering_class_id
         WHERE wa.run_id = ?1
         ORDER BY wa.tier_index ASC, wa.recipient_role ASC, wa.recipient_label ASC`
      )
      .bind(runId)
      .all();

    return c.json({
      run: {
        ...run,
        tierSummaries: JSON.parse(run.summary_json),
      },
      allocations,
    });
  });

  // Finalize waterfall run immutably (step_up_sponsor_admin; once finalized, cannot be altered!)
  router.post(
    "/runs/:runId/finalize",
    enforceManifestPolicy("POST /api/waterfalls/runs/:runId/finalize"),
    async (c) => {
      const principal = c.get("principal")!;
      const runId = c.req.param("runId");
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const existing = await db
        .prepare("SELECT id, offering_id, status, distributable_cents, total_lp_cents, total_gp_cents FROM waterfall_runs WHERE id = ?1")
        .bind(runId)
        .first<{
          id: string;
          offering_id: string;
          status: string;
          distributable_cents: number;
          total_lp_cents: number;
          total_gp_cents: number;
        }>();
      if (!existing) return c.json({ error: "Waterfall run not found" }, 404);
      if (existing.status === "finalized") {
        return c.json({ error: "Waterfall run is already finalized and immutable" }, 409);
      }

      const res = await db
        .prepare(
          `UPDATE waterfall_runs
           SET status = 'finalized', finalized_by_user_id = ?1, finalized_at = ?2
           WHERE id = ?3 AND status = 'draft'`
        )
        .bind(principal.userId, nowIso, runId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Waterfall run was already finalized" }, 409);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "waterfall.run_finalized",
        targetType: "waterfall_run",
        targetId: runId,
        metadata: {
          offeringId: existing.offering_id,
          distributableCents: existing.distributable_cents,
        },
      });

      await scheduleSignedWebhooks(c, db, "waterfall.finalized", {
        runId,
        offeringId: existing.offering_id,
        distributableCents: existing.distributable_cents,
        totalLpCents: existing.total_lp_cents,
        totalGpCents: existing.total_gp_cents,
        finalizedAt: nowIso,
      });

      return c.json({ ok: true, status: "finalized", finalizedAt: nowIso });
    }
  );

  // Formula-injection-safe CPA CSV export of waterfall allocations
  router.get(
    "/runs/:runId/export.csv",
    enforceManifestPolicy("GET /api/waterfalls/runs/:runId/export.csv"),
    async (c) => {
      const runId = c.req.param("runId");
      const db = primaryDb(c.env.DB);
      const run = await db
        .prepare(
          `SELECT wr.id, wr.as_of_date, wr.status, o.name AS offering_name
           FROM waterfall_runs wr
           INNER JOIN offerings o ON o.id = wr.offering_id
           WHERE wr.id = ?1`
        )
        .bind(runId)
        .first<{ id: string; as_of_date: string; status: string; offering_name: string }>();
      if (!run) return c.json({ error: "Waterfall run not found" }, 404);

      const { results: allocs } = await db
        .prepare(
          `SELECT wa.tier_index, wa.tier_type, wa.recipient_role, wa.recipient_label,
                  wa.amount_cents, oc.name AS class_name
           FROM waterfall_allocations wa
           LEFT JOIN holdings h ON h.id = wa.holding_id
           LEFT JOIN offering_classes oc ON oc.id = h.offering_class_id
           WHERE wa.run_id = ?1
           ORDER BY wa.tier_index ASC, wa.recipient_role ASC, wa.recipient_label ASC`
        )
        .bind(runId)
        .all<{
          tier_index: number;
          tier_type: string;
          recipient_role: string;
          recipient_label: string;
          amount_cents: number;
          class_name: string | null;
        }>();

      const csv = serializeCsv(
        ["offering", "as_of_date", "run_status", "tier_index", "tier_type", "role", "recipient", "class", "amount_usd"],
        allocs.map((a) => [
          run.offering_name,
          run.as_of_date,
          run.status,
          String(a.tier_index),
          a.tier_type,
          a.recipient_role,
          a.recipient_label,
          a.class_name ?? "",
          formatCentsDecimal(a.amount_cents),
        ])
      );

      return new Response(csv, {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="waterfall-${run.as_of_date}.csv"`,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        },
      });
    }
  );

  return router;
}
