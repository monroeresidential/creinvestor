import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { evaluateProfilePayoutEligibility } from "@server/security/bank-controls";
import { isValidCalendarDate } from "@server/security/csv";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { scheduleSignedWebhooks } from "@server/security/webhooks";
import { allocateProRataCents } from "@server/waterfall/engine";

const createCapitalCallSchema = z.object({
  offeringId: z.string().uuid(),
  offeringClassId: z.string().uuid().nullable().optional(),
  title: z.string().trim().min(2).max(160),
  callDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(isValidCalendarDate, "Invalid callDate"),
  dueDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(isValidCalendarDate, "Invalid dueDate"),
  totalCalledCents: z.number().int().positive().max(100_000_000_000),
  notes: z.string().trim().max(1000).nullable().optional(),
});

const fundCallItemSchema = z.object({
  amountCents: z.number().int().positive().max(100_000_000_000),
  effectiveDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(isValidCalendarDate, "Invalid effectiveDate"),
  reference: z.string().trim().max(120).nullable().optional(),
});

const createDistributionBatchSchema = z
  .object({
    offeringId: z.string().uuid(),
    waterfallRunId: z.string().uuid().optional(),
    totalCents: z.number().int().positive().max(100_000_000_000).optional(),
    effectiveDate: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .refine(isValidCalendarDate, "Invalid effectiveDate"),
  })
  .refine(
    (v) => (v.waterfallRunId !== undefined) !== (v.totalCents !== undefined),
    "Provide exactly one of waterfallRunId (finalized) or totalCents (pro-rata)"
  );

// ─────────────────────────────── CAPITAL CALLS (/api/capital-calls) ───────────────────────────────

export function createCapitalCallRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get("/", enforceManifestPolicy("GET /api/capital-calls"), async (c) => {
    const db = primaryDb(c.env.DB);
    const offeringId = new URL(c.req.url).searchParams.get("offeringId")?.trim() || null;
    const where = offeringId ? "WHERE cc.offering_id = ?1" : "";
    const binds = offeringId ? [offeringId] : [];
    const { results } = await db
      .prepare(
        `SELECT cc.*, o.name AS offering_name, oc.name AS offering_class_name,
                COALESCE((SELECT SUM(ci.funded_cents) FROM capital_call_items ci WHERE ci.capital_call_id = cc.id), 0) AS total_funded_cents,
                (SELECT COUNT(*) FROM capital_call_items ci WHERE ci.capital_call_id = cc.id) AS item_count
         FROM capital_calls cc
         INNER JOIN offerings o ON o.id = cc.offering_id
         LEFT JOIN offering_classes oc ON oc.id = cc.offering_class_id
         ${where}
         ORDER BY cc.call_date DESC, cc.created_at DESC LIMIT 200`
      )
      .bind(...binds)
      .all();
    return c.json({ capitalCalls: results });
  });

  // Issue a pro-rata commitment-type capital call weighted by unfunded commitments
  router.post("/", enforceManifestPolicy("POST /api/capital-calls"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createCapitalCallSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid capital call payload", details: parsed.error.flatten() }, 400);
    }
    if (parsed.data.dueDate < parsed.data.callDate) {
      return c.json({ error: "dueDate must be on or after callDate" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const offering = await db
      .prepare("SELECT id FROM offerings WHERE id = ?1")
      .bind(parsed.data.offeringId)
      .first<{ id: string }>();
    if (!offering) return c.json({ error: "Offering not found" }, 404);

    if (parsed.data.offeringClassId) {
      const cls = await db
        .prepare("SELECT id FROM offering_classes WHERE id = ?1 AND offering_id = ?2")
        .bind(parsed.data.offeringClassId, parsed.data.offeringId)
        .first<{ id: string }>();
      if (!cls) return c.json({ error: "Offering class does not belong to this offering" }, 400);
    }

    const classFilter = parsed.data.offeringClassId ? "AND h.offering_class_id = ?2" : "";
    const binds = parsed.data.offeringClassId
      ? [parsed.data.offeringId, parsed.data.offeringClassId]
      : [parsed.data.offeringId];

    const [{ results: holdings }, { results: openCalls }, { results: priorRocRows }] = await Promise.all([
      db
        .prepare(
          `SELECT h.id, h.profile_id, h.committed_cents, h.funded_cents
           FROM holdings h
           WHERE h.offering_id = ?1
             AND h.status IN ('committed', 'active')
             ${classFilter}
           ORDER BY h.id ASC`
        )
        .bind(...binds)
        .all<{ id: string; profile_id: string; committed_cents: number; funded_cents: number }>(),
      // S1: Subtract already-called-but-unfunded amounts across open calls so commitments can never be over-called!
      db
        .prepare(
          `SELECT ci.holding_id, COALESCE(SUM(ci.called_cents - ci.funded_cents), 0) AS open_called_unfunded
           FROM capital_call_items ci
           INNER JOIN capital_calls cc ON cc.id = ci.capital_call_id
           WHERE cc.offering_id = ?1
             AND cc.status IN ('issued', 'partially_funded')
             AND ci.status IN ('pending', 'partial')
           GROUP BY ci.holding_id`
        )
        .bind(parsed.data.offeringId)
        .all<{ holding_id: string; open_called_unfunded: number }>(),
      // Should-Fix #3: Add back posted ROC to net `funded_cents` so returned capital cannot be re-called!
      db
        .prepare(
          `SELECT holding_id, COALESCE(SUM(ABS(amount_cents)), 0) AS total_roc
           FROM transactions
           WHERE offering_id = ?1 AND status = 'posted' AND tx_type = 'return_of_capital'
           GROUP BY holding_id`
        )
        .bind(parsed.data.offeringId)
        .all<{ holding_id: string; total_roc: number }>(),
    ]);

    const openCalledByHolding = new Map<string, number>();
    for (const row of openCalls) {
      openCalledByHolding.set(row.holding_id, row.open_called_unfunded);
    }
    const priorRocByHolding = new Map<string, number>();
    for (const row of priorRocRows) {
      priorRocByHolding.set(row.holding_id, row.total_roc);
    }

    const eligible = holdings
      .map((h) => {
        const grossContributed = h.funded_cents + (priorRocByHolding.get(h.id) ?? 0);
        return {
          id: h.id,
          profileId: h.profile_id,
          unfunded: Math.max(
            0,
            h.committed_cents - grossContributed - (openCalledByHolding.get(h.id) ?? 0)
          ),
        };
      })
      .filter((h) => h.unfunded > 0);

    const totalUnfunded = eligible.reduce((s, h) => s + h.unfunded, 0);
    if (eligible.length === 0 || totalUnfunded === 0) {
      return c.json({ error: "No holdings with remaining unfunded commitments found" }, 400);
    }
    if (parsed.data.totalCalledCents > totalUnfunded) {
      return c.json(
        {
          error: `Requested call ($${(parsed.data.totalCalledCents / 100).toFixed(2)}) exceeds total remaining unfunded commitments ($${(totalUnfunded / 100).toFixed(2)})`,
        },
        400
      );
    }

    const split = allocateProRataCents(
      parsed.data.totalCalledCents,
      eligible.map((h) => ({ id: h.id, weight: h.unfunded }))
    );

    const callId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const stmts: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO capital_calls (
             id, offering_id, offering_class_id, title, call_date, due_date,
             total_called_cents, status, notes, created_by_user_id, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'issued', ?8, ?9, ?10, ?10)`
        )
        .bind(
          callId,
          parsed.data.offeringId,
          parsed.data.offeringClassId ?? null,
          parsed.data.title,
          parsed.data.callDate,
          parsed.data.dueDate,
          parsed.data.totalCalledCents,
          parsed.data.notes ?? null,
          principal.userId,
          nowIso
        ),
    ];

    const createdItems: Array<{ id: string; holdingId: string; calledCents: number }> = [];
    for (const h of eligible) {
      const amt = split.get(h.id) ?? 0;
      if (amt <= 0) continue;
      const itemId = crypto.randomUUID();
      createdItems.push({ id: itemId, holdingId: h.id, calledCents: amt });
      stmts.push(
        db
          .prepare(
            `INSERT INTO capital_call_items (
               id, capital_call_id, holding_id, profile_id, called_cents, funded_cents, status, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0, 'pending', ?6)`
          )
          .bind(itemId, callId, h.id, h.profileId, amt, nowIso)
      );
    }

    await db.batch(stmts);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "capital_call.issued",
      targetType: "capital_call",
      targetId: callId,
      metadata: {
        offeringId: parsed.data.offeringId,
        totalCalledCents: parsed.data.totalCalledCents,
        itemCount: createdItems.length,
      },
    });

    await scheduleSignedWebhooks(c, db, "capital_call.issued", {
      capitalCallId: callId,
      offeringId: parsed.data.offeringId,
      title: parsed.data.title,
      totalCalledCents: parsed.data.totalCalledCents,
      dueDate: parsed.data.dueDate,
      itemCount: createdItems.length,
    });

    return c.json({ ok: true, id: callId, items: createdItems }, 201);
  });

  router.get("/:id", enforceManifestPolicy("GET /api/capital-calls/:id"), async (c) => {
    const callId = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const call = await db
      .prepare(
        `SELECT cc.*, o.name AS offering_name
         FROM capital_calls cc INNER JOIN offerings o ON o.id = cc.offering_id
         WHERE cc.id = ?1`
      )
      .bind(callId)
      .first();
    if (!call) return c.json({ error: "Capital call not found" }, 404);

    const { results: items } = await db
      .prepare(
        `SELECT ci.*, p.profile_name, p.legal_name
         FROM capital_call_items ci
         INNER JOIN investor_profiles p ON p.id = ci.profile_id
         WHERE ci.capital_call_id = ?1
         ORDER BY p.profile_name ASC`
      )
      .bind(callId)
      .all();
    return c.json({ capitalCall: call, items });
  });

  // Record investor funding of a capital call item -> atomically posts ledger contribution & updates holding funded_cents!
  router.post(
    "/:id/items/:itemId/fund",
    enforceManifestPolicy("POST /api/capital-calls/:id/items/:itemId/fund"),
    async (c) => {
      const principal = c.get("principal")!;
      const callId = c.req.param("id");
      const itemId = c.req.param("itemId");
      const parsed = fundCallItemSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid funding payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const item = await db
        .prepare(
          `SELECT ci.id, ci.capital_call_id, ci.holding_id, ci.profile_id, ci.called_cents, ci.funded_cents, ci.status,
                  ci.last_transaction_id,
                  cc.offering_id, cc.title AS call_title, cc.call_date, cc.status AS call_status,
                  h.status AS holding_status, h.committed_cents AS holding_committed_cents, h.funded_cents AS holding_funded_cents
           FROM capital_call_items ci
           INNER JOIN capital_calls cc ON cc.id = ci.capital_call_id
           INNER JOIN holdings h ON h.id = ci.holding_id
           WHERE ci.id = ?1 AND ci.capital_call_id = ?2`
        )
        .bind(itemId, callId)
        .first<{
          id: string;
          capital_call_id: string;
          holding_id: string;
          profile_id: string;
          called_cents: number;
          funded_cents: number;
          status: string;
          last_transaction_id: string | null;
          offering_id: string;
          call_title: string;
          call_date: string;
          call_status: string;
          holding_status: string;
          holding_committed_cents: number;
          holding_funded_cents: number;
        }>();
      if (!item) return c.json({ error: "Capital call item not found" }, 404);
      if (item.status === "cancelled" || item.call_status === "cancelled") {
        return c.json({ error: "Capital call is cancelled" }, 409);
      }
      if (item.holding_status !== "committed" && item.holding_status !== "active") {
        return c.json({ error: "Cannot fund a capital call for a redeemed or transferred holding" }, 409);
      }
      if (parsed.data.effectiveDate < item.call_date) {
        return c.json({ error: `Funding effectiveDate must be on or after callDate (${item.call_date})` }, 400);
      }
      const remainingToFund = item.called_cents - item.funded_cents;
      if (parsed.data.amountCents > remainingToFund) {
        return c.json({ error: "Funding amount exceeds remaining called balance" }, 400);
      }
      const priorRocRow = await db
        .prepare(
          `SELECT COALESCE(SUM(ABS(amount_cents)), 0) AS total_roc
           FROM transactions
           WHERE holding_id = ?1 AND status = 'posted' AND tx_type = 'return_of_capital'`
        )
        .bind(item.holding_id)
        .first<{ total_roc: number }>();
      const holdingGrossFunded = item.holding_funded_cents + (priorRocRow?.total_roc ?? 0);
      if (holdingGrossFunded + parsed.data.amountCents > item.holding_committed_cents) {
        return c.json({ error: "Funding amount would exceed the holding's total commitment" }, 400);
      }

      const nextFunded = item.funded_cents + parsed.data.amountCents;
      const nextStatus = nextFunded >= item.called_cents ? "funded" : "partial";
      const txId = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      // Atomic CAS batch respecting FK order AND gross-contributed committed-cap guard (S1 + Should-Fix #3):
      const batchRes = await db.batch([
        db
          .prepare(
            `UPDATE capital_call_items
             SET funded_cents = ?1, status = ?2, updated_at = ?3
             WHERE id = ?4 AND capital_call_id = ?5 AND funded_cents = ?6
               AND funded_cents + ?7 <= called_cents
               AND status IN ('pending', 'partial')
               AND EXISTS (
                 SELECT 1 FROM holdings
                 WHERE id = ?8 AND status IN ('committed', 'active')
                   AND (
                     funded_cents
                     + COALESCE((SELECT SUM(ABS(t.amount_cents)) FROM transactions t WHERE t.holding_id = holdings.id AND t.status = 'posted' AND t.tx_type = 'return_of_capital'), 0)
                     + ?7
                   ) <= committed_cents
               )`
          )
          .bind(
            nextFunded,
            nextStatus,
            nowIso,
            itemId,
            callId,
            item.funded_cents,
            parsed.data.amountCents,
            item.holding_id
          ),
        db
          .prepare(
            `INSERT INTO transactions (
               id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
               effective_date, status, reference, memo, created_by_user_id, created_at
             )
             SELECT ?1, ?2, ?3, ?4, 'contribution', ?5, ?5, ?6, 'posted', ?7, ?8, ?9, ?10
             WHERE EXISTS (
               SELECT 1 FROM capital_call_items
               WHERE id = ?11
                 AND funded_cents = ?12
                 AND COALESCE(last_transaction_id, '') = COALESCE(?13, '')
             )`
          )
          .bind(
            txId,
            item.holding_id,
            item.offering_id,
            item.profile_id,
            parsed.data.amountCents,
            parsed.data.effectiveDate,
            parsed.data.reference ?? `CALL-${callId.slice(0, 8)}`,
            `Capital Call: ${item.call_title}`,
            principal.userId,
            nowIso,
            itemId,
            nextFunded,
            item.last_transaction_id
          ),
        db
          .prepare(
            `UPDATE capital_call_items
             SET last_transaction_id = ?1
             WHERE id = ?2 AND EXISTS (SELECT 1 FROM transactions WHERE id = ?1)`
          )
          .bind(txId, itemId),
        db
          .prepare(
            `UPDATE holdings
             SET funded_cents = funded_cents + ?1,
                 status = CASE WHEN status = 'committed' THEN 'active' ELSE status END,
                 updated_at = ?2
             WHERE id = ?3
               AND EXISTS (SELECT 1 FROM transactions WHERE id = ?4)`
          )
          .bind(parsed.data.amountCents, nowIso, item.holding_id, txId),
        db
          .prepare(
            `UPDATE capital_calls
             SET status = CASE
                   WHEN NOT EXISTS (SELECT 1 FROM capital_call_items WHERE capital_call_id = ?1 AND status != 'funded')
                     THEN 'funded'
                   ELSE 'partially_funded'
                 END,
                 updated_at = ?2
             WHERE id = ?1 AND EXISTS (SELECT 1 FROM transactions WHERE id = ?3)`
          )
          .bind(callId, nowIso, txId),
      ]);

      if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Capital call item was updated concurrently; please reload" }, 409);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "capital_call.item_funded",
        targetType: "capital_call_item",
        targetId: itemId,
        metadata: {
          capitalCallId: callId,
          holdingId: item.holding_id,
          amountCents: parsed.data.amountCents,
          transactionId: txId,
        },
      });

      return c.json({ ok: true, transactionId: txId, status: nextStatus, fundedCents: nextFunded });
    }
  );

  return router;
}

// ─────────────────────────────── DISTRIBUTION BATCHES (/api/distributions/batches) ───────────────────────────────

export function createDistributionBatchRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get("/", enforceManifestPolicy("GET /api/distributions/batches"), async (c) => {
    const db = primaryDb(c.env.DB);
    const offeringId = new URL(c.req.url).searchParams.get("offeringId")?.trim() || null;
    const where = offeringId ? "WHERE db.offering_id = ?1" : "";
    const binds = offeringId ? [offeringId] : [];
    const { results } = await db
      .prepare(
        `SELECT db.*, o.name AS offering_name,
                (SELECT COUNT(*) FROM distribution_batch_items bi WHERE bi.batch_id = db.id AND bi.status = 'held_fraud_control') AS held_item_count,
                (SELECT COUNT(*) FROM distribution_batch_items bi WHERE bi.batch_id = db.id AND bi.status = 'released') AS released_item_count
         FROM distribution_batches db
         INNER JOIN offerings o ON o.id = db.offering_id
         ${where}
         ORDER BY db.created_at DESC LIMIT 200`
      )
      .bind(...binds)
      .all();
    return c.json({ batches: results });
  });

  // Create draft distribution batch from either a finalized waterfall run OR pro-rata across active holdings
  router.post("/", enforceManifestPolicy("POST /api/distributions/batches"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createDistributionBatchSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid distribution batch payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const itemMap = new Map<
      string,
      { holdingId: string; profileId: string; amountCents: number; rocCents: number }
    >();

    if (parsed.data.waterfallRunId) {
      const run = await db
        .prepare("SELECT id, offering_id, status FROM waterfall_runs WHERE id = ?1 AND offering_id = ?2")
        .bind(parsed.data.waterfallRunId, parsed.data.offeringId)
        .first<{ id: string; offering_id: string; status: string }>();
      if (!run) return c.json({ error: "Waterfall run not found for this offering" }, 404);
      if (run.status !== "finalized") {
        return c.json({ error: "Only finalized waterfall runs can generate a distribution batch" }, 400);
      }

      const { results: allocs } = await db
        .prepare(
          `SELECT holding_id, profile_id,
                  SUM(amount_cents) AS total_cents,
                  SUM(CASE WHEN tier_type = 'return_of_capital' THEN amount_cents ELSE 0 END) AS roc_cents
           FROM waterfall_allocations
           WHERE run_id = ?1 AND recipient_role = 'lp' AND holding_id IS NOT NULL AND profile_id IS NOT NULL
           GROUP BY holding_id, profile_id`
        )
        .bind(run.id)
        .all<{ holding_id: string; profile_id: string; total_cents: number; roc_cents: number }>();

      for (const a of allocs) {
        if (a.total_cents > 0) {
          itemMap.set(a.holding_id, {
            holdingId: a.holding_id,
            profileId: a.profile_id,
            amountCents: a.total_cents,
            rocCents: Math.min(a.roc_cents, a.total_cents),
          });
        }
      }
    } else {
      const { results: holdings } = await db
        .prepare(
          `SELECT id, profile_id, funded_cents, committed_cents
           FROM holdings
           WHERE offering_id = ?1 AND status IN ('committed', 'active') AND funded_cents > 0
           ORDER BY id ASC`
        )
        .bind(parsed.data.offeringId)
        .all<{ id: string; profile_id: string; funded_cents: number; committed_cents: number }>();

      if (holdings.length === 0) {
        return c.json({ error: "No funded active holdings found for this offering" }, 400);
      }
      const split = allocateProRataCents(
        parsed.data.totalCents!,
        holdings.map((h) => ({ id: h.id, weight: h.funded_cents }))
      );
      for (const h of holdings) {
        const amt = split.get(h.id) ?? 0;
        if (amt > 0) {
          itemMap.set(h.id, { holdingId: h.id, profileId: h.profile_id, amountCents: amt, rocCents: 0 });
        }
      }
    }

    if (itemMap.size === 0) {
      return c.json({ error: "No positive LP payout items to distribute" }, 400);
    }

    const profileIds = [...new Set([...itemMap.values()].map((it) => it.profileId))];
    const prefByProfile = new Map<string, string>();
    const CHUNK = 80;
    for (let i = 0; i < profileIds.length; i += CHUNK) {
      const slice = profileIds.slice(i, i + CHUNK);
      const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
      const { results: profs } = await db
        .prepare(`SELECT id, distribution_preference FROM investor_profiles WHERE id IN (${ph})`)
        .bind(...slice)
        .all<{ id: string; distribution_preference: string }>();
      for (const p of profs) prefByProfile.set(p.id, p.distribution_preference);
    }

    const totalBatchCents = [...itemMap.values()].reduce((s, it) => s + it.amountCents, 0);
    const batchId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    const stmts: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO distribution_batches (
             id, offering_id, waterfall_run_id, effective_date, status,
             total_cents, released_cents, held_cents, created_by_user_id, created_at
           ) VALUES (?1, ?2, ?3, ?4, 'draft', ?5, 0, 0, ?6, ?7)`
        )
        .bind(
          batchId,
          parsed.data.offeringId,
          parsed.data.waterfallRunId ?? null,
          parsed.data.effectiveDate,
          totalBatchCents,
          principal.userId,
          nowIso
        ),
    ];

    for (const it of itemMap.values()) {
      const pref = prefByProfile.get(it.profileId) ?? "ach";
      const method = pref === "check" || pref === "reinvest" ? pref : "ach";
      stmts.push(
        db
          .prepare(
            `INSERT INTO distribution_batch_items (
               id, batch_id, holding_id, profile_id, bank_account_id, payout_method,
               amount_cents, roc_cents, status, hold_reason, created_at
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, 'pending', NULL, ?8)`
          )
          .bind(
            crypto.randomUUID(),
            batchId,
            it.holdingId,
            it.profileId,
            method,
            it.amountCents,
            it.rocCents,
            nowIso
          )
      );
    }

    try {
      await db.batch(stmts);
    } catch (err) {
      if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
        return c.json({ error: "A distribution batch already exists for this waterfall run" }, 409);
      }
      throw err;
    }

    return c.json({ ok: true, id: batchId, totalCents: totalBatchCents, itemCount: itemMap.size }, 201);
  });

  router.get("/:id", enforceManifestPolicy("GET /api/distributions/batches/:id"), async (c) => {
    const batchId = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const batch = await db
      .prepare(
        `SELECT db.*, o.name AS offering_name
         FROM distribution_batches db INNER JOIN offerings o ON o.id = db.offering_id
         WHERE db.id = ?1`
      )
      .bind(batchId)
      .first();
    if (!batch) return c.json({ error: "Distribution batch not found" }, 404);

    const { results: items } = await db
      .prepare(
        `SELECT bi.*, p.profile_name, p.legal_name, b.bank_name, b.account_last4
         FROM distribution_batch_items bi
         INNER JOIN investor_profiles p ON p.id = bi.profile_id
         LEFT JOIN bank_accounts b ON b.id = bi.bank_account_id
         WHERE bi.batch_id = ?1
         ORDER BY p.profile_name ASC`
      )
      .bind(batchId)
      .all();
    return c.json({ batch, items });
  });

  // Execute distribution batch (step_up_sponsor_admin) — STRICTLY ENFORCES Commit 7 bank verification & cooling-off + check address cooling-off!
  router.post(
    "/:id/execute",
    enforceManifestPolicy("POST /api/distributions/batches/:id/execute"),
    async (c) => {
      const principal = c.get("principal")!;
      const batchId = c.req.param("id");
      const db = primaryDb(c.env.DB);

      const batch = await db
        .prepare("SELECT id, offering_id, effective_date, status, total_cents FROM distribution_batches WHERE id = ?1")
        .bind(batchId)
        .first<{
          id: string;
          offering_id: string;
          effective_date: string;
          status: string;
          total_cents: number;
        }>();
      if (!batch) return c.json({ error: "Distribution batch not found" }, 404);
      if (batch.status === "executed") {
        return c.json({ error: "Distribution batch has already been executed" }, 409);
      }

      const { results: items } = await db
        .prepare(
          `SELECT bi.id, bi.holding_id, bi.profile_id, bi.amount_cents, bi.roc_cents,
                  p.distribution_preference, p.payout_address_cooling_off_until
           FROM distribution_batch_items bi
           INNER JOIN investor_profiles p ON p.id = bi.profile_id
           WHERE bi.batch_id = ?1 AND bi.status = 'pending'`
        )
        .bind(batchId)
        .all<{
          id: string;
          holding_id: string;
          profile_id: string;
          amount_cents: number;
          roc_cents: number;
          distribution_preference: string;
          payout_address_cooling_off_until: string | null;
        }>();

      // Fetch active bank accounts for all recipient profiles
      const profileIds = [...new Set(items.map((it) => it.profile_id))];
      const bankByProfile = new Map<
        string,
        { id: string; status: string; verified_at: string | null; cooling_off_until: string }
      >();
      const CHUNK = 80;
      for (let i = 0; i < profileIds.length; i += CHUNK) {
        const slice = profileIds.slice(i, i + CHUNK);
        const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
        const { results: banks } = await db
          .prepare(
            `SELECT id, profile_id, status, verified_at, cooling_off_until
             FROM bank_accounts
             WHERE profile_id IN (${ph}) AND status = 'active'`
          )
          .bind(...slice)
          .all<{
            id: string;
            profile_id: string;
            status: string;
            verified_at: string | null;
            cooling_off_until: string;
          }>();
        for (const b of banks) bankByProfile.set(b.profile_id, b);
      }

      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      let releasedCents = 0;
      let heldCents = 0;
      let releasedCount = 0;
      let heldCount = 0;

      // Single atomic SQLite transaction (`db.batch`):
      // 1. Claims `distribution_batches` (`draft` -> `executed`),
      // 2. Re-verifies live bank/address eligibility INSIDE the SQLite write (S5 — eliminates TOCTOU!),
      //    falling back to `held_fraud_control` if bank or address changed concurrently,
      // 3. Posts ROC share as `return_of_capital` (with `funded_delta_cents = -roc` & holding decrement — B2)
      //    and profit/pref share as `distribution` (`funded_delta_cents = 0`),
      // 4. Recomputes exact `released_cents` / `held_cents` from committed items!
      const itemStmts: D1PreparedStatement[] = [];
      for (const it of items) {
        const pref =
          it.distribution_preference === "check" || it.distribution_preference === "reinvest"
            ? it.distribution_preference
            : "ach";
        const activeBank = bankByProfile.get(it.profile_id) ?? null;
        const elig = evaluateProfilePayoutEligibility({
          distributionPreference: pref,
          payoutAddressCoolingOffUntil: it.payout_address_cooling_off_until,
          activeBankAccount: activeBank,
          nowMs,
        });

        if (!elig.eligible) {
          itemStmts.push(
            db
              .prepare(
                `UPDATE distribution_batch_items
                 SET status = 'held_fraud_control', bank_account_id = ?1, payout_method = ?2,
                     hold_reason = ?3
                 WHERE id = ?4 AND batch_id = ?5 AND status = 'pending'
                   AND EXISTS (SELECT 1 FROM distribution_batches WHERE id = ?5 AND status = 'executed')`
              )
              .bind(activeBank?.id ?? null, pref, elig.holdReason, it.id, batchId)
          );
        } else {
          // S5: Atomic live-eligibility predicate inside the release UPDATE!
          if (pref === "ach") {
            itemStmts.push(
              db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET status = 'released', bank_account_id = ?1, payout_method = 'ach',
                       hold_reason = NULL, released_at = ?2
                   WHERE id = ?3 AND batch_id = ?4 AND status = 'pending'
                     AND EXISTS (SELECT 1 FROM distribution_batches WHERE id = ?4 AND status = 'executed')
                     AND EXISTS (
                       SELECT 1 FROM bank_accounts b
                       WHERE b.id = ?1
                         AND b.profile_id = distribution_batch_items.profile_id
                         AND b.status = 'active'
                         AND b.verified_at IS NOT NULL
                         AND b.cooling_off_until <= ?2
                     )`
                )
                .bind(activeBank!.id, nowIso, it.id, batchId)
            );
          } else if (pref === "check") {
            itemStmts.push(
              db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET status = 'released', bank_account_id = NULL, payout_method = 'check',
                       hold_reason = NULL, released_at = ?1
                   WHERE id = ?2 AND batch_id = ?3 AND status = 'pending'
                     AND EXISTS (SELECT 1 FROM distribution_batches WHERE id = ?3 AND status = 'executed')
                     AND EXISTS (
                       SELECT 1 FROM investor_profiles p
                       WHERE p.id = distribution_batch_items.profile_id
                         AND p.distribution_preference = 'check'
                         AND (p.payout_address_cooling_off_until IS NULL OR p.payout_address_cooling_off_until <= ?1)
                     )`
                )
                .bind(nowIso, it.id, batchId)
            );
          } else {
            itemStmts.push(
              db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET status = 'released', bank_account_id = NULL, payout_method = 'reinvest',
                       hold_reason = NULL, released_at = ?1
                   WHERE id = ?2 AND batch_id = ?3 AND status = 'pending'
                     AND EXISTS (SELECT 1 FROM distribution_batches WHERE id = ?3 AND status = 'executed')
                     AND EXISTS (
                       SELECT 1 FROM investor_profiles p
                       WHERE p.id = distribution_batch_items.profile_id
                         AND p.distribution_preference = 'reinvest'
                     )`
                )
                .bind(nowIso, it.id, batchId)
            );
          }

          // Fallback hold if a concurrent bank/address edit invalidated eligibility between read and write (S5):
          itemStmts.push(
            db
              .prepare(
                `UPDATE distribution_batch_items
                 SET status = 'held_fraud_control', bank_account_id = ?1, payout_method = ?2,
                     hold_reason = 'Payout details changed or entered cooling-off concurrently'
                 WHERE id = ?3 AND batch_id = ?4 AND status = 'pending'
                   AND EXISTS (SELECT 1 FROM distribution_batches WHERE id = ?4 AND status = 'executed')`
              )
              .bind(activeBank?.id ?? null, pref, it.id, batchId)
          );

          // B2: Split ordinary distribution vs return_of_capital ledger transactions!
          const rocAmount = Math.min(it.roc_cents, it.amount_cents);
          const distAmount = Math.max(0, it.amount_cents - rocAmount);

          if (distAmount > 0) {
            const distTxId = crypto.randomUUID();
            itemStmts.push(
              db
                .prepare(
                  `INSERT INTO transactions (
                     id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
                     effective_date, status, reference, memo, created_by_user_id, created_at
                   )
                   SELECT ?1, ?2, ?3, ?4, 'distribution', ?5, 0, ?6, 'posted', ?7, ?8, ?9, ?10
                   WHERE EXISTS (
                     SELECT 1 FROM distribution_batch_items
                     WHERE id = ?11 AND status = 'released' AND transaction_id IS NULL
                   )`
                )
                .bind(
                  distTxId,
                  it.holding_id,
                  batch.offering_id,
                  it.profile_id,
                  distAmount,
                  batch.effective_date,
                  `DIST-${batchId.slice(0, 8)}`,
                  `Distribution batch (${pref})`,
                  principal.userId,
                  nowIso,
                  it.id
                ),
              db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET transaction_id = ?1
                   WHERE id = ?2 AND transaction_id IS NULL
                     AND EXISTS (SELECT 1 FROM transactions WHERE id = ?1)`
                )
                .bind(distTxId, it.id)
            );
          }

          if (rocAmount > 0) {
            const rocTxId = crypto.randomUUID();
            itemStmts.push(
              db
                .prepare(
                  `INSERT INTO transactions (
                     id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
                     effective_date, status, reference, memo, created_by_user_id, created_at
                   )
                   SELECT ?1, ?2, ?3, ?4, 'return_of_capital', ?5, ?6, ?7, 'posted', ?8, ?9, ?10, ?11
                   WHERE EXISTS (
                     SELECT 1 FROM distribution_batch_items
                     WHERE id = ?12 AND status = 'released' AND roc_transaction_id IS NULL
                   )`
                )
                .bind(
                  rocTxId,
                  it.holding_id,
                  batch.offering_id,
                  it.profile_id,
                  rocAmount,
                  -rocAmount,
                  batch.effective_date,
                  `ROC-${batchId.slice(0, 8)}`,
                  `Return of Capital (${pref})`,
                  principal.userId,
                  nowIso,
                  it.id
                ),
              db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET roc_transaction_id = ?1
                   WHERE id = ?2 AND roc_transaction_id IS NULL
                     AND EXISTS (SELECT 1 FROM transactions WHERE id = ?1)`
                )
                .bind(rocTxId, it.id),
              db
                .prepare(
                  `UPDATE holdings
                   SET funded_cents = MAX(0, funded_cents - ?1), updated_at = ?2
                   WHERE id = ?3 AND EXISTS (SELECT 1 FROM transactions WHERE id = ?4)`
                )
                .bind(rocAmount, nowIso, it.holding_id, rocTxId)
            );
          }
        }
      }

      const batchClaim = db
        .prepare(
          `UPDATE distribution_batches
           SET status = 'executed', executed_by_user_id = ?1, executed_at = ?2
           WHERE id = ?3 AND status = 'draft'`
        )
        .bind(principal.userId, nowIso, batchId);

      const recomputeTotals = db
        .prepare(
          `UPDATE distribution_batches
           SET released_cents = COALESCE((SELECT SUM(amount_cents) FROM distribution_batch_items WHERE batch_id = ?1 AND status = 'released'), 0),
               held_cents = COALESCE((SELECT SUM(amount_cents) FROM distribution_batch_items WHERE batch_id = ?1 AND status = 'held_fraud_control'), 0)
           WHERE id = ?1`
        )
        .bind(batchId);

      const batchRes = await db.batch([batchClaim, ...itemStmts, recomputeTotals]);
      if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Distribution batch was already executed concurrently" }, 409);
      }

      const totalsRow = await db
        .prepare(
          `SELECT released_cents, held_cents,
                  (SELECT COUNT(*) FROM distribution_batch_items WHERE batch_id = ?1 AND status = 'released') AS released_count,
                  (SELECT COUNT(*) FROM distribution_batch_items WHERE batch_id = ?1 AND status = 'held_fraud_control') AS held_count
           FROM distribution_batches WHERE id = ?1`
        )
        .bind(batchId)
        .first<{
          released_cents: number;
          held_cents: number;
          released_count: number;
          held_count: number;
        }>();

      releasedCents = totalsRow?.released_cents ?? 0;
      heldCents = totalsRow?.held_cents ?? 0;
      releasedCount = totalsRow?.released_count ?? 0;
      heldCount = totalsRow?.held_count ?? 0;

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "distribution.batch_executed",
        targetType: "distribution_batch",
        targetId: batchId,
        metadata: {
          offeringId: batch.offering_id,
          releasedCents,
          heldCents,
          releasedCount,
          heldCount,
        },
      });

      await scheduleSignedWebhooks(c, db, "distribution.executed", {
        batchId,
        offeringId: batch.offering_id,
        effectiveDate: batch.effective_date,
        totalCents: batch.total_cents,
        releasedCents,
        heldCents,
        releasedCount,
        heldCount,
      });

      return c.json({
        ok: true,
        status: "executed",
        releasedCents,
        heldCents,
        releasedCount,
        heldCount,
      });
    }
  );

  // Release a single previously-held item AFTER Commit 7 bank verification & cooling-off (or address cooling-off) clears!
  router.post(
    "/:id/items/:itemId/release",
    enforceManifestPolicy("POST /api/distributions/batches/:id/items/:itemId/release"),
    async (c) => {
      const principal = c.get("principal")!;
      const batchId = c.req.param("id");
      const itemId = c.req.param("itemId");
      const db = primaryDb(c.env.DB);

      const item = await db
        .prepare(
          `SELECT bi.id, bi.batch_id, bi.holding_id, bi.profile_id, bi.amount_cents, bi.roc_cents, bi.status,
                  db.offering_id, db.effective_date, db.status AS batch_status,
                  p.distribution_preference, p.payout_address_cooling_off_until
           FROM distribution_batch_items bi
           INNER JOIN distribution_batches db ON db.id = bi.batch_id
           INNER JOIN investor_profiles p ON p.id = bi.profile_id
           WHERE bi.id = ?1 AND bi.batch_id = ?2`
        )
        .bind(itemId, batchId)
        .first<{
          id: string;
          batch_id: string;
          holding_id: string;
          profile_id: string;
          amount_cents: number;
          roc_cents: number;
          status: string;
          offering_id: string;
          effective_date: string;
          batch_status: string;
          distribution_preference: string;
          payout_address_cooling_off_until: string | null;
        }>();
      if (!item) return c.json({ error: "Distribution batch item not found" }, 404);
      if (item.batch_status !== "executed" || item.status !== "held_fraud_control") {
        return c.json({ error: "Item is not currently held under payout fraud controls" }, 409);
      }

      const activeBank = await db
        .prepare(
          `SELECT id, status, verified_at, cooling_off_until
           FROM bank_accounts
           WHERE profile_id = ?1 AND status = 'active' LIMIT 1`
        )
        .bind(item.profile_id)
        .first<{ id: string; status: string; verified_at: string | null; cooling_off_until: string }>();

      const pref =
        item.distribution_preference === "check" || item.distribution_preference === "reinvest"
          ? item.distribution_preference
          : "ach";
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const elig = evaluateProfilePayoutEligibility({
        distributionPreference: pref,
        payoutAddressCoolingOffUntil: item.payout_address_cooling_off_until,
        activeBankAccount: activeBank ?? null,
        nowMs,
      });

      if (!elig.eligible) {
        return c.json(
          {
            error: `Payout remains held by fraud controls: ${elig.holdReason}`,
            code: "PAYOUT_FRAUD_HOLD",
            holdReason: elig.holdReason,
          },
          409
        );
      }

      // S5: Atomic live-eligibility predicate inside the release UPDATE (eliminates TOCTOU vs concurrent bank/address edit)!
      const releaseClaim =
        pref === "ach"
          ? db
              .prepare(
                `UPDATE distribution_batch_items
                 SET status = 'released', bank_account_id = ?1, payout_method = 'ach',
                     hold_reason = NULL, released_at = ?2
                 WHERE id = ?3 AND batch_id = ?4 AND status = 'held_fraud_control'
                   AND EXISTS (
                     SELECT 1 FROM bank_accounts b
                     WHERE b.id = ?1
                       AND b.profile_id = distribution_batch_items.profile_id
                       AND b.status = 'active'
                       AND b.verified_at IS NOT NULL
                       AND b.cooling_off_until <= ?2
                   )`
              )
              .bind(activeBank!.id, nowIso, itemId, batchId)
          : pref === "check"
            ? db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET status = 'released', bank_account_id = NULL, payout_method = 'check',
                       hold_reason = NULL, released_at = ?1
                   WHERE id = ?2 AND batch_id = ?3 AND status = 'held_fraud_control'
                     AND EXISTS (
                       SELECT 1 FROM investor_profiles p
                       WHERE p.id = distribution_batch_items.profile_id
                         AND p.distribution_preference = 'check'
                         AND (p.payout_address_cooling_off_until IS NULL OR p.payout_address_cooling_off_until <= ?1)
                     )`
                )
                .bind(nowIso, itemId, batchId)
            : db
                .prepare(
                  `UPDATE distribution_batch_items
                   SET status = 'released', bank_account_id = NULL, payout_method = 'reinvest',
                       hold_reason = NULL, released_at = ?1
                   WHERE id = ?2 AND batch_id = ?3 AND status = 'held_fraud_control'
                     AND EXISTS (
                       SELECT 1 FROM investor_profiles p
                       WHERE p.id = distribution_batch_items.profile_id
                         AND p.distribution_preference = 'reinvest'
                     )`
                )
                .bind(nowIso, itemId, batchId);

      const rocAmount = Math.min(item.roc_cents, item.amount_cents);
      const distAmount = Math.max(0, item.amount_cents - rocAmount);
      const distTxId = distAmount > 0 ? crypto.randomUUID() : null;
      const rocTxId = rocAmount > 0 ? crypto.randomUUID() : null;

      const releaseStmts: D1PreparedStatement[] = [releaseClaim];
      if (distTxId) {
        releaseStmts.push(
          db
            .prepare(
              `INSERT INTO transactions (
                 id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
                 effective_date, status, reference, memo, created_by_user_id, created_at
               )
               SELECT ?1, ?2, ?3, ?4, 'distribution', ?5, 0, ?6, 'posted', ?7, ?8, ?9, ?10
               WHERE EXISTS (
                 SELECT 1 FROM distribution_batch_items
                 WHERE id = ?11 AND status = 'released' AND transaction_id IS NULL
               )`
            )
            .bind(
              distTxId,
              item.holding_id,
              item.offering_id,
              item.profile_id,
              distAmount,
              item.effective_date,
              `DIST-${batchId.slice(0, 8)}`,
              `Distribution batch release (${pref})`,
              principal.userId,
              nowIso,
              itemId
            ),
          db
            .prepare(
              `UPDATE distribution_batch_items
               SET transaction_id = ?1
               WHERE id = ?2 AND transaction_id IS NULL
                 AND EXISTS (SELECT 1 FROM transactions WHERE id = ?1)`
            )
            .bind(distTxId, itemId)
        );
      }
      if (rocTxId) {
        releaseStmts.push(
          db
            .prepare(
              `INSERT INTO transactions (
                 id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
                 effective_date, status, reference, memo, created_by_user_id, created_at
               )
               SELECT ?1, ?2, ?3, ?4, 'return_of_capital', ?5, ?6, ?7, 'posted', ?8, ?9, ?10, ?11
               WHERE EXISTS (
                 SELECT 1 FROM distribution_batch_items
                 WHERE id = ?12 AND status = 'released' AND roc_transaction_id IS NULL
               )`
            )
            .bind(
              rocTxId,
              item.holding_id,
              item.offering_id,
              item.profile_id,
              rocAmount,
              -rocAmount,
              item.effective_date,
              `ROC-${batchId.slice(0, 8)}`,
              `Return of Capital release (${pref})`,
              principal.userId,
              nowIso,
              itemId
            ),
          db
            .prepare(
              `UPDATE distribution_batch_items
               SET roc_transaction_id = ?1
               WHERE id = ?2 AND roc_transaction_id IS NULL
                 AND EXISTS (SELECT 1 FROM transactions WHERE id = ?1)`
            )
            .bind(rocTxId, itemId),
          db
            .prepare(
              `UPDATE holdings
               SET funded_cents = MAX(0, funded_cents - ?1), updated_at = ?2
               WHERE id = ?3 AND EXISTS (SELECT 1 FROM transactions WHERE id = ?4)`
            )
            .bind(rocAmount, nowIso, item.holding_id, rocTxId)
        );
      }
      releaseStmts.push(
        db
          .prepare(
            `UPDATE distribution_batches
             SET released_cents = COALESCE((SELECT SUM(amount_cents) FROM distribution_batch_items WHERE batch_id = ?1 AND status = 'released'), 0),
                 held_cents = COALESCE((SELECT SUM(amount_cents) FROM distribution_batch_items WHERE batch_id = ?1 AND status = 'held_fraud_control'), 0)
             WHERE id = ?1`
          )
          .bind(batchId)
      );

      const batchRes = await db.batch(releaseStmts);
      if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
        const afterRow = await db
          .prepare("SELECT status FROM distribution_batch_items WHERE id = ?1")
          .bind(itemId)
          .first<{ status: string }>();
        if (afterRow?.status === "held_fraud_control") {
          return c.json(
            {
              error: "Payout eligibility changed concurrently (bank verification or cooling-off)",
              code: "PAYOUT_FRAUD_HOLD",
            },
            409
          );
        }
        return c.json({ error: "Item was already released concurrently" }, 409);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "distribution.held_item_released",
        targetType: "distribution_batch_item",
        targetId: itemId,
        metadata: {
          batchId,
          holdingId: item.holding_id,
          amountCents: item.amount_cents,
          rocCents: rocAmount,
          transactionId: distTxId,
          rocTransactionId: rocTxId,
        },
      });

      return c.json({
        ok: true,
        status: "released",
        transactionId: distTxId ?? rocTxId,
        rocTransactionId: rocTxId,
      });
    }
  );

  return router;
}
