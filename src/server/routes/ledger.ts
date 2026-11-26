import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import {
  formatCentsDecimal,
  isValidCalendarDate,
  parseCsvText,
  parseDollarsToCents,
  readCsvImportPayload,
  serializeCsv,
} from "@server/security/csv";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";

const OFFERING_STATUSES = ["draft", "open", "closed", "exited"] as const;
const OFFERING_RULES = ["506b", "506c"] as const;
const HOLDING_STATUSES = ["committed", "active", "redeemed", "transferred"] as const;
const TX_TYPES = [
  "contribution",
  "distribution",
  "return_of_capital",
  "preferred_return",
  "fee",
  "adjustment",
] as const;
const TX_STATUSES = ["pending", "posted", "voided"] as const;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const calendarDateSchema = z
  .string()
  .refine(isValidCalendarDate, "Date must be a valid calendar date in YYYY-MM-DD format");

const createOfferingSchema = z.object({
  name: z.string().trim().min(1).max(160),
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9][a-z0-9-]{1,79}$/),
  entityName: z.string().trim().max(200).nullable().optional(),
  assetType: z.string().trim().max(100).nullable().optional(),
  location: z.string().trim().max(150).nullable().optional(),
  status: z.enum(OFFERING_STATUSES).optional(),
  offeringRule: z.enum(OFFERING_RULES).optional(),
  targetRaiseCents: z.number().int().min(0).max(10_000_000_000_000).nullable().optional(),
  minimumInvestmentCents: z.number().int().min(0).max(1_000_000_000_000).nullable().optional(),
  classes: z
    .array(
      z.object({
        name: z.string().trim().min(1).max(80),
        preferredReturnBps: z.number().int().min(0).max(10_000).nullable().optional(),
        description: z.string().trim().max(500).nullable().optional(),
      })
    )
    .max(20)
    .optional(),
});

const updateOfferingSchema = createOfferingSchema.omit({ slug: true, classes: true }).partial();

const createClassSchema = z.object({
  name: z.string().trim().min(1).max(80),
  preferredReturnBps: z.number().int().min(0).max(10_000).nullable().optional(),
  description: z.string().trim().max(500).nullable().optional(),
});

// `fundedCents` is intentionally omitted from holding schemas (M3): funded balances mutate ONLY via posted ledger transactions.
const createHoldingSchema = z
  .object({
    offeringId: z.string().uuid(),
    offeringClassId: z.string().uuid().nullable().optional(),
    profileId: z.string().uuid(),
    status: z.enum(HOLDING_STATUSES).optional(),
    committedCents: z.number().int().min(0).max(1_000_000_000_000),
    ownershipBps: z.number().int().min(0).max(10_000).nullable().optional(),
    units: z.string().trim().max(60).nullable().optional(),
    investedAt: calendarDateSchema.nullable().optional(),
    notes: z.string().max(4000).nullable().optional(),
  })
  .strict();

const updateHoldingSchema = createHoldingSchema
  .omit({ offeringId: true, profileId: true })
  .partial()
  .strict();

const createTransactionSchema = z.object({
  holdingId: z.string().uuid(),
  txType: z.enum(TX_TYPES),
  amountCents: z.number().int().refine((n) => n !== 0, "amountCents must be non-zero"),
  effectiveDate: calendarDateSchema,
  status: z.enum(["pending", "posted"]).optional(),
  applyToFunded: z.boolean().optional(),
  reference: z.string().trim().max(120).nullable().optional(),
  memo: z.string().max(1000).nullable().optional(),
});

const updateTransactionSchema = z.object({
  status: z.enum(["posted", "voided"]).optional(),
  applyToFunded: z.boolean().optional(),
  reference: z.string().trim().max(120).nullable().optional(),
  memo: z.string().max(1000).nullable().optional(),
});

function computeFundedDelta(input: {
  txType: (typeof TX_TYPES)[number];
  amountCents: number;
  status: "pending" | "posted";
  applyToFunded?: boolean;
}): { ok: true; delta: number } | { ok: false; error: string } {
  if (input.txType !== "adjustment" && input.amountCents <= 0) {
    return {
      ok: false,
      error: `amountCents must be positive for txType '${input.txType}' (use 'adjustment' for signed corrections)`,
    };
  }
  if (input.status !== "posted") {
    return { ok: true, delta: 0 };
  }
  if (input.txType === "contribution") {
    return { ok: true, delta: input.amountCents };
  }
  if (input.txType === "return_of_capital") {
    return { ok: true, delta: -input.amountCents };
  }
  if (input.txType === "adjustment" && input.applyToFunded) {
    return { ok: true, delta: input.amountCents };
  }
  return { ok: true, delta: 0 };
}

export function createLedgerRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // ─────────────────────────────── OFFERINGS ───────────────────────────────

  router.get("/offerings", enforceManifestPolicy("GET /api/ledger/offerings"), async (c) => {
    const db = primaryDb(c.env.DB);
    const [offRes, classRes] = await Promise.all([
      db
        .prepare(
          `SELECT
             o.*,
             COALESCE((SELECT SUM(h.committed_cents) FROM holdings h WHERE h.offering_id = o.id AND h.status IN ('committed', 'active')), 0) AS total_committed_cents,
             COALESCE((SELECT SUM(h.funded_cents) FROM holdings h WHERE h.offering_id = o.id AND h.status IN ('committed', 'active')), 0) AS total_funded_cents,
             (SELECT COUNT(DISTINCT h.profile_id) FROM holdings h WHERE h.offering_id = o.id AND h.status IN ('committed', 'active')) AS investor_count
           FROM offerings o ORDER BY o.created_at DESC`
        )
        .all<{ id: string; [key: string]: unknown }>(),
      db.prepare("SELECT * FROM offering_classes ORDER BY name ASC").all<{
        id: string;
        offering_id: string;
        [key: string]: unknown;
      }>(),
    ]);

    const offerings = offRes.results.map((o) => ({
      ...o,
      classes: classRes.results.filter((cl) => cl.offering_id === o.id),
    }));
    return c.json({ offerings });
  });

  router.post("/offerings", enforceManifestPolicy("POST /api/ledger/offerings"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createOfferingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid offering payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const dup = await db
      .prepare("SELECT id FROM offerings WHERE slug = ?1")
      .bind(parsed.data.slug)
      .first<{ id: string }>();
    if (dup) {
      return c.json({ error: "Offering slug already exists" }, 409);
    }

    const offeringId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "ledger.offering_created",
      targetType: "offering",
      targetId: offeringId,
      metadata: {
        slug: parsed.data.slug,
        rule: parsed.data.offeringRule ?? "506b",
        targetRaiseCents: parsed.data.targetRaiseCents ?? null,
      },
    });

    const statements: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO offerings (
             id, name, slug, entity_name, asset_type, location, status, offering_rule,
             target_raise_cents, minimum_investment_cents, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)`
        )
        .bind(
          offeringId,
          parsed.data.name,
          parsed.data.slug,
          parsed.data.entityName ?? null,
          parsed.data.assetType ?? null,
          parsed.data.location ?? null,
          parsed.data.status ?? "open",
          parsed.data.offeringRule ?? "506b",
          parsed.data.targetRaiseCents ?? null,
          parsed.data.minimumInvestmentCents ?? null,
          nowIso
        ),
    ];

    for (const cl of parsed.data.classes ?? []) {
      statements.push(
        db
          .prepare(
            "INSERT INTO offering_classes (id, offering_id, name, preferred_return_bps, description, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
          )
          .bind(
            crypto.randomUUID(),
            offeringId,
            cl.name,
            cl.preferredReturnBps ?? null,
            cl.description ?? null,
            nowIso
          )
      );
    }

    await db.batch(statements);
    return c.json({ ok: true, id: offeringId }, 201);
  });

  router.patch(
    "/offerings/:id",
    enforceManifestPolicy("PATCH /api/ledger/offerings/:id"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("id");
      const parsed = updateOfferingSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid offering update payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare("SELECT id, status, target_raise_cents FROM offerings WHERE id = ?1")
        .bind(offeringId)
        .first<{ id: string; status: string; target_raise_cents: number | null }>();
      if (!existing) return c.json({ error: "Offering not found" }, 404);

      const nowIso = new Date().toISOString();
      const sets: string[] = ["updated_at = ?1"];
      const binds: unknown[] = [nowIso];
      const addSet = (col: string, val: unknown) => {
        binds.push(val);
        sets.push(`${col} = ?${binds.length}`);
      };

      if (parsed.data.name !== undefined) addSet("name", parsed.data.name);
      if (parsed.data.entityName !== undefined) addSet("entity_name", parsed.data.entityName);
      if (parsed.data.assetType !== undefined) addSet("asset_type", parsed.data.assetType);
      if (parsed.data.location !== undefined) addSet("location", parsed.data.location);
      if (parsed.data.status !== undefined) addSet("status", parsed.data.status);
      if (parsed.data.offeringRule !== undefined) addSet("offering_rule", parsed.data.offeringRule);
      if (parsed.data.targetRaiseCents !== undefined) {
        addSet("target_raise_cents", parsed.data.targetRaiseCents);
      }
      if (parsed.data.minimumInvestmentCents !== undefined) {
        addSet("minimum_investment_cents", parsed.data.minimumInvestmentCents);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "ledger.offering_updated",
        targetType: "offering",
        targetId: offeringId,
        metadata: {
          oldStatus: existing.status,
          newStatus: parsed.data.status ?? existing.status,
          oldTargetRaiseCents: existing.target_raise_cents,
          newTargetRaiseCents:
            parsed.data.targetRaiseCents !== undefined
              ? parsed.data.targetRaiseCents
              : existing.target_raise_cents,
          fields: Object.keys(parsed.data),
        },
      });

      binds.push(offeringId);
      const batchStmts: D1PreparedStatement[] = [
        db.prepare(`UPDATE offerings SET ${sets.join(", ")} WHERE id = ?${binds.length}`).bind(...binds),
      ];
      // SEC Reg D safeguard: downgrading an offering to 506(b) atomically enforces private_506b deal room visibility!
      if (parsed.data.offeringRule === "506b") {
        batchStmts.push(
          db
            .prepare(
              "UPDATE deal_rooms SET visibility = 'private_506b', updated_at = ?1 WHERE offering_id = ?2 AND visibility = 'public_506c'"
            )
            .bind(nowIso, offeringId)
        );
      }
      await db.batch(batchStmts);

      return c.json({ ok: true });
    }
  );

  router.post(
    "/offerings/:id/classes",
    enforceManifestPolicy("POST /api/ledger/offerings/:id/classes"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("id");
      const parsed = createClassSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid offering class payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const off = await db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(offeringId)
        .first<{ id: string }>();
      if (!off) return c.json({ error: "Offering not found" }, 404);

      const dup = await db
        .prepare("SELECT id FROM offering_classes WHERE offering_id = ?1 AND LOWER(name) = LOWER(?2)")
        .bind(offeringId, parsed.data.name)
        .first<{ id: string }>();
      if (dup) return c.json({ error: "Class name already exists for this offering" }, 409);

      const classId = crypto.randomUUID();
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "ledger.offering_class_created",
        targetType: "offering_class",
        targetId: classId,
        metadata: {
          offeringId,
          name: parsed.data.name,
          preferredReturnBps: parsed.data.preferredReturnBps ?? null,
        },
      });

      await db
        .prepare(
          "INSERT INTO offering_classes (id, offering_id, name, preferred_return_bps, description, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
        )
        .bind(
          classId,
          offeringId,
          parsed.data.name,
          parsed.data.preferredReturnBps ?? null,
          parsed.data.description ?? null,
          new Date().toISOString()
        )
        .run();

      return c.json({ ok: true, id: classId }, 201);
    }
  );

  // ─────────────────────────────── HOLDINGS ───────────────────────────────

  router.get("/holdings", enforceManifestPolicy("GET /api/ledger/holdings"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const where: string[] = [];
    const params: unknown[] = [];
    const bind = (val: unknown) => {
      params.push(val);
      return `?${params.length}`;
    };

    const offeringId = url.searchParams.get("offeringId")?.trim();
    if (offeringId) where.push(`h.offering_id = ${bind(offeringId)}`);
    const profileId = url.searchParams.get("profileId")?.trim();
    if (profileId) where.push(`h.profile_id = ${bind(profileId)}`);
    const contactId = url.searchParams.get("contactId")?.trim();
    if (contactId) where.push(`p.contact_id = ${bind(contactId)}`);
    const status = url.searchParams.get("status")?.trim();
    if (status && (HOLDING_STATUSES as readonly string[]).includes(status)) {
      where.push(`h.status = ${bind(status)}`);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const { results } = await db
      .prepare(
        `SELECT
           h.*, o.name AS offering_name, o.slug AS offering_slug,
           oc.name AS offering_class_name,
           p.profile_name, p.legal_name, p.entity_type, p.contact_id,
           ct.full_name AS contact_name, ct.email AS contact_email
         FROM holdings h
         INNER JOIN offerings o ON o.id = h.offering_id
         INNER JOIN investor_profiles p ON p.id = h.profile_id
         INNER JOIN contacts ct ON ct.id = p.contact_id
         LEFT JOIN offering_classes oc ON oc.id = h.offering_class_id
         ${whereClause}
         ORDER BY h.created_at DESC LIMIT 300`
      )
      .bind(...params)
      .all();

    return c.json({ holdings: results });
  });

  router.post("/holdings", enforceManifestPolicy("POST /api/ledger/holdings"), async (c) => {
    const principal = c.get("principal")!;
    const rawBody = await c.req.json().catch(() => null);
    if (rawBody && typeof rawBody === "object" && "fundedCents" in rawBody) {
      return c.json(
        {
          error:
            "fundedCents cannot be set directly on holdings; record funded capital via POST /api/ledger/transactions",
        },
        400
      );
    }
    const parsed = createHoldingSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: "Invalid holding payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const [off, prof] = await Promise.all([
      db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(parsed.data.offeringId)
        .first<{ id: string }>(),
      db
        .prepare("SELECT id, contact_id FROM investor_profiles WHERE id = ?1")
        .bind(parsed.data.profileId)
        .first<{ id: string; contact_id: string }>(),
    ]);
    if (!off) return c.json({ error: "Offering not found" }, 404);
    if (!prof) return c.json({ error: "Investor profile not found" }, 404);

    if (parsed.data.offeringClassId) {
      const cls = await db
        .prepare("SELECT id FROM offering_classes WHERE id = ?1 AND offering_id = ?2")
        .bind(parsed.data.offeringClassId, parsed.data.offeringId)
        .first<{ id: string }>();
      if (!cls) {
        return c.json({ error: "Offering class does not belong to this offering" }, 400);
      }
    }

    const holdingId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "ledger.holding_created",
      targetType: "holding",
      targetId: holdingId,
      metadata: {
        offeringId: parsed.data.offeringId,
        profileId: parsed.data.profileId,
        committedCents: parsed.data.committedCents,
      },
    });

    await db
      .prepare(
        `INSERT INTO holdings (
           id, offering_id, offering_class_id, profile_id, status,
           committed_cents, funded_cents, ownership_bps, units, invested_at, notes,
           created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11, ?11)`
      )
      .bind(
        holdingId,
        parsed.data.offeringId,
        parsed.data.offeringClassId ?? null,
        parsed.data.profileId,
        parsed.data.status ?? "active",
        parsed.data.committedCents,
        parsed.data.ownershipBps ?? null,
        parsed.data.units ?? null,
        parsed.data.investedAt ?? null,
        parsed.data.notes ?? null,
        nowIso
      )
      .run();

    return c.json({ ok: true, id: holdingId }, 201);
  });

  router.patch("/holdings/:id", enforceManifestPolicy("PATCH /api/ledger/holdings/:id"), async (c) => {
    const principal = c.get("principal")!;
    const holdingId = c.req.param("id");
    const rawBody = await c.req.json().catch(() => null);
    if (rawBody && typeof rawBody === "object" && "fundedCents" in rawBody) {
      return c.json(
        {
          error:
            "fundedCents cannot be edited directly; mutate funded balances only via ledger transactions",
        },
        400
      );
    }
    const parsed = updateHoldingSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: "Invalid holding update payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare(
        "SELECT id, offering_id, status, committed_cents, ownership_bps FROM holdings WHERE id = ?1"
      )
      .bind(holdingId)
      .first<{
        id: string;
        offering_id: string;
        status: string;
        committed_cents: number;
        ownership_bps: number | null;
      }>();
    if (!existing) return c.json({ error: "Holding not found" }, 404);

    if (parsed.data.offeringClassId) {
      const cls = await db
        .prepare("SELECT id FROM offering_classes WHERE id = ?1 AND offering_id = ?2")
        .bind(parsed.data.offeringClassId, existing.offering_id)
        .first<{ id: string }>();
      if (!cls) {
        return c.json({ error: "Offering class does not belong to this holding's offering" }, 400);
      }
    }

    const nowIso = new Date().toISOString();
    const sets: string[] = ["updated_at = ?1"];
    const binds: unknown[] = [nowIso];
    const addSet = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };

    if (parsed.data.offeringClassId !== undefined) {
      addSet("offering_class_id", parsed.data.offeringClassId);
    }
    if (parsed.data.status !== undefined) addSet("status", parsed.data.status);
    if (parsed.data.committedCents !== undefined) {
      addSet("committed_cents", parsed.data.committedCents);
    }
    if (parsed.data.ownershipBps !== undefined) addSet("ownership_bps", parsed.data.ownershipBps);
    if (parsed.data.units !== undefined) addSet("units", parsed.data.units);
    if (parsed.data.investedAt !== undefined) addSet("invested_at", parsed.data.investedAt);
    if (parsed.data.notes !== undefined) addSet("notes", parsed.data.notes);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "ledger.holding_updated",
      targetType: "holding",
      targetId: holdingId,
      metadata: {
        oldStatus: existing.status,
        newStatus: parsed.data.status ?? existing.status,
        oldCommittedCents: existing.committed_cents,
        newCommittedCents: parsed.data.committedCents ?? existing.committed_cents,
        oldOwnershipBps: existing.ownership_bps,
        newOwnershipBps:
          parsed.data.ownershipBps !== undefined
            ? parsed.data.ownershipBps
            : existing.ownership_bps,
        fields: Object.keys(parsed.data),
      },
    });

    binds.push(holdingId);
    await db
      .prepare(`UPDATE holdings SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
      .bind(...binds)
      .run();

    return c.json({ ok: true });
  });

  // ─────────────────────────────── TRANSACTIONS LEDGER ───────────────────────────────

  router.get("/transactions", enforceManifestPolicy("GET /api/ledger/transactions"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const where: string[] = [];
    const params: unknown[] = [];
    const bind = (val: unknown) => {
      params.push(val);
      return `?${params.length}`;
    };

    const holdingId = url.searchParams.get("holdingId")?.trim();
    if (holdingId) where.push(`t.holding_id = ${bind(holdingId)}`);
    const offeringId = url.searchParams.get("offeringId")?.trim();
    if (offeringId) where.push(`t.offering_id = ${bind(offeringId)}`);
    const profileId = url.searchParams.get("profileId")?.trim();
    if (profileId) where.push(`t.profile_id = ${bind(profileId)}`);
    const txType = url.searchParams.get("txType")?.trim();
    if (txType && (TX_TYPES as readonly string[]).includes(txType)) {
      where.push(`t.tx_type = ${bind(txType)}`);
    }
    const status = url.searchParams.get("status")?.trim();
    if (status && (TX_STATUSES as readonly string[]).includes(status)) {
      where.push(`t.status = ${bind(status)}`);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const { results } = await db
      .prepare(
        `SELECT
           t.id, t.holding_id, t.offering_id, t.profile_id, t.tx_type, t.amount_cents,
           t.funded_delta_cents, t.effective_date, t.status, t.reference, t.memo,
           t.voided_at, t.created_by_user_id, t.created_at,
           o.name AS offering_name, o.slug AS offering_slug,
           p.profile_name, p.legal_name, ct.full_name AS contact_name
         FROM transactions t
         INNER JOIN offerings o ON o.id = t.offering_id
         INNER JOIN investor_profiles p ON p.id = t.profile_id
         INNER JOIN contacts ct ON ct.id = p.contact_id
         ${whereClause}
         ORDER BY t.effective_date DESC, t.created_at DESC
         LIMIT 500`
      )
      .bind(...params)
      .all();

    return c.json({ transactions: results });
  });

  // Formula-injection-safe CSV export preserving negative numbers with explicit truncation headers (L2)
  router.get(
    "/transactions/export.csv",
    enforceManifestPolicy("GET /api/ledger/transactions/export.csv"),
    async (c) => {
      const principal = c.get("principal")!;
      const db = primaryDb(c.env.DB);
      const url = new URL(c.req.url);
      const where: string[] = [];
      const params: unknown[] = [];
      const bind = (val: unknown) => {
        params.push(val);
        return `?${params.length}`;
      };

      const offeringId = url.searchParams.get("offeringId")?.trim();
      if (offeringId) where.push(`t.offering_id = ${bind(offeringId)}`);
      const profileId = url.searchParams.get("profileId")?.trim();
      if (profileId) where.push(`t.profile_id = ${bind(profileId)}`);

      const whereClause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
      const [countRow, listRes] = await Promise.all([
        db
          .prepare(`SELECT COUNT(*) AS total FROM transactions t ${whereClause}`)
          .bind(...params)
          .first<{ total: number }>(),
        db
          .prepare(
            `SELECT
               t.id, t.holding_id, o.slug AS offering_slug, o.name AS offering_name,
               p.profile_name, p.legal_name, t.tx_type, t.amount_cents,
               t.effective_date, t.status, t.reference, t.memo, t.created_at
             FROM transactions t
             INNER JOIN offerings o ON o.id = t.offering_id
             INNER JOIN investor_profiles p ON p.id = t.profile_id
             ${whereClause}
             ORDER BY t.effective_date DESC, t.created_at DESC
             LIMIT 2000`
          )
          .bind(...params)
          .all<{
            id: string;
            holding_id: string;
            offering_slug: string;
            offering_name: string;
            profile_name: string;
            legal_name: string;
            tx_type: string;
            amount_cents: number;
            effective_date: string;
            status: string;
            reference: string | null;
            memo: string | null;
            created_at: string;
          }>(),
      ]);

      const results = listRes.results;
      const total = countRow?.total ?? results.length;
      const truncated = results.length < total;

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "ledger.transactions_exported",
        targetType: "transaction_export",
        targetId: null,
        metadata: { rowCount: results.length, totalRows: total, truncated },
      });

      const headers = [
        "id",
        "holding_id",
        "offering_slug",
        "offering_name",
        "profile_name",
        "legal_name",
        "tx_type",
        "amount_dollars",
        "effective_date",
        "status",
        "reference",
        "memo",
        "created_at",
      ];
      const rows = results.map((r) => [
        r.id,
        r.holding_id,
        r.offering_slug,
        r.offering_name,
        r.profile_name,
        r.legal_name,
        r.tx_type,
        formatCentsDecimal(r.amount_cents),
        r.effective_date,
        r.status,
        r.reference ?? "",
        r.memo ?? "",
        r.created_at,
      ]);

      return new Response(serializeCsv(headers, rows), {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="creinvestor-ledger.csv"',
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
          "X-Export-Total-Rows": String(total),
          "X-Export-Truncated": String(truncated),
        },
      });
    }
  );

  router.post(
    "/transactions/import-csv",
    enforceManifestPolicy("POST /api/ledger/transactions/import-csv"),
    async (c) => {
      const principal = c.get("principal")!;
      const bodyRes = await readCsvImportPayload(c.req.raw);
      if (!bodyRes.ok) {
        return c.json({ error: bodyRes.error }, bodyRes.status);
      }

      let parsedCsv;
      try {
        parsedCsv = parseCsvText(bodyRes.text);
      } catch (err) {
        return c.json(
          { error: err instanceof Error ? err.message : "Malformed CSV input" },
          400
        );
      }

      if (parsedCsv.rows.length === 0) {
        return c.json({ error: "CSV contains no data rows" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [allHoldingsRes, existingTxRes] = await Promise.all([
        db
          .prepare("SELECT id, offering_id, profile_id, funded_cents FROM holdings")
          .all<{ id: string; offering_id: string; profile_id: string; funded_cents: number }>(),
        db
          .prepare(
            "SELECT id, holding_id, tx_type, amount_cents, effective_date, reference FROM transactions"
          )
          .all<{
            id: string;
            holding_id: string;
            tx_type: string;
            amount_cents: number;
            effective_date: string;
            reference: string | null;
          }>(),
      ]);

      const holdingMap = new Map(allHoldingsRes.results.map((h) => [h.id, h]));
      const projectedFunded = new Map(
        allHoldingsRes.results.map((h) => [h.id, h.funded_cents])
      );
      const existingIds = new Set(existingTxRes.results.map((t) => t.id));
      const existingRefKeys = new Set(
        existingTxRes.results
          .filter((t) => t.reference)
          .map((t) => `${t.holding_id}|${t.tx_type}|${t.amount_cents}|${t.effective_date}|${t.reference}`)
      );

      const nowIso = new Date().toISOString();
      const errors: Array<{ row: number; error: string }> = [];
      let skippedCount = 0;
      const rowBatches: Array<{ csvRowNum: number; stmts: D1PreparedStatement[] }> = [];
      let queuedForImportCount = 0;

      for (let i = 0; i < parsedCsv.rows.length; i++) {
        const rowNum = i + 2;
        const r = parsedCsv.rows[i]!;
        const holdingId = (r.holding_id ?? "").trim();
        const holding = holdingMap.get(holdingId);
        if (!holding) {
          errors.push({ row: rowNum, error: `Unknown holding_id: ${holdingId}` });
          skippedCount += 1;
          continue;
        }

        const txTypeRaw = (r.tx_type ?? "").trim().toLowerCase();
        if (!(TX_TYPES as readonly string[]).includes(txTypeRaw)) {
          errors.push({ row: rowNum, error: `Invalid tx_type: ${txTypeRaw}` });
          skippedCount += 1;
          continue;
        }
        const txType = txTypeRaw as (typeof TX_TYPES)[number];

        if (txType === "adjustment" && principal.role !== "sponsor_admin") {
          errors.push({ row: rowNum, error: "Only sponsor_admin may import adjustment transactions" });
          skippedCount += 1;
          continue;
        }

        const effectiveDate = (r.effective_date ?? "").trim();
        if (!isValidCalendarDate(effectiveDate)) {
          errors.push({
            row: rowNum,
            error: `Invalid calendar effective_date (expected YYYY-MM-DD): ${effectiveDate}`,
          });
          skippedCount += 1;
          continue;
        }

        const amountRaw = r.amount_dollars ?? r.amount ?? "";
        const amountCents = parseDollarsToCents(amountRaw);
        if (amountCents === null || amountCents === 0) {
          errors.push({ row: rowNum, error: `Invalid non-zero amount_dollars: ${amountRaw}` });
          skippedCount += 1;
          continue;
        }

        // Strict status validation (M4): reject 'voided' and unknown/typo statuses!
        const statusRaw = (r.status ?? "").trim().toLowerCase();
        if (statusRaw !== "" && statusRaw !== "posted" && statusRaw !== "pending") {
          errors.push({
            row: rowNum,
            error: `Invalid status '${statusRaw}' (only 'posted' or 'pending' allowed on import)`,
          });
          skippedCount += 1;
          continue;
        }
        const status: "pending" | "posted" = statusRaw === "pending" ? "pending" : "posted";

        const reference = (r.reference ?? "").trim();
        const memo = (r.memo ?? "").trim();
        if (reference.length > 120) {
          errors.push({ row: rowNum, error: "reference exceeds 120-character limit" });
          skippedCount += 1;
          continue;
        }
        if (memo.length > 1000) {
          errors.push({ row: rowNum, error: "memo exceeds 1000-character limit" });
          skippedCount += 1;
          continue;
        }

        // Idempotency checks (M4): reject duplicate `id` (prevents export->re-import double-counting!)
        // and duplicate non-empty `(holding_id, tx_type, amount_cents, effective_date, reference)`.
        const providedId = (r.id ?? "").trim();
        let txId: string;
        if (providedId) {
          if (!UUID_RE.test(providedId)) {
            errors.push({ row: rowNum, error: `Invalid UUID in id column: ${providedId}` });
            skippedCount += 1;
            continue;
          }
          if (existingIds.has(providedId)) {
            errors.push({ row: rowNum, error: `Duplicate transaction id already exists: ${providedId}` });
            skippedCount += 1;
            continue;
          }
          txId = providedId;
        } else {
          txId = crypto.randomUUID();
        }

        const refKey = reference
          ? `${holding.id}|${txType}|${amountCents}|${effectiveDate}|${reference}`
          : null;
        if (refKey && existingRefKeys.has(refKey)) {
          errors.push({
            row: rowNum,
            error: `Duplicate transaction reference already imported: ${reference}`,
          });
          skippedCount += 1;
          continue;
        }

        const deltaRes = computeFundedDelta({ txType, amountCents, status });
        if (!deltaRes.ok) {
          errors.push({ row: rowNum, error: deltaRes.error });
          skippedCount += 1;
          continue;
        }

        const curFunded = projectedFunded.get(holding.id) ?? 0;
        if (curFunded + deltaRes.delta < 0) {
          errors.push({
            row: rowNum,
            error: "Transaction would reduce holding funded balance below zero",
          });
          skippedCount += 1;
          continue;
        }

        existingIds.add(txId);
        if (refKey) existingRefKeys.add(refKey);
        projectedFunded.set(holding.id, curFunded + deltaRes.delta);

        const pair: D1PreparedStatement[] = [
          db
            .prepare(
              `INSERT INTO transactions (
                 id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
                 effective_date, status, reference, memo, created_by_user_id, created_at
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`
            )
            .bind(
              txId,
              holding.id,
              holding.offering_id,
              holding.profile_id,
              txType,
              amountCents,
              deltaRes.delta,
              effectiveDate,
              status,
              reference || null,
              memo || null,
              principal.userId,
              nowIso
            ),
        ];
        if (deltaRes.delta !== 0) {
          pair.push(
            db
              .prepare(
                "UPDATE holdings SET funded_cents = funded_cents + ?1, updated_at = ?2 WHERE id = ?3"
              )
              .bind(deltaRes.delta, nowIso, holding.id)
          );
        }
        rowBatches.push({ csvRowNum: rowNum, stmts: pair });
        queuedForImportCount += 1;
      }

      let committedCount = 0;
      if (queuedForImportCount > 0) {
        const ROW_CHUNK = 50;
        for (let start = 0; start < rowBatches.length; start += ROW_CHUNK) {
          const slice = rowBatches.slice(start, start + ROW_CHUNK);
          const flat = slice.flatMap((entry) => entry.stmts);
          try {
            await db.batch(flat);
            committedCount += slice.length;
          } catch (err) {
            // M4: Audit actual committed rows (if any) and accurately report partial commit range instead of misleading "aborted".
            if (committedCount > 0) {
              await appendAuditLog(c.env, {
                actorId: principal.userId,
                actorRole: principal.role,
                action: "ledger.transactions_imported",
                targetType: "transaction_import",
                targetId: null,
                metadata: {
                  importedCount: committedCount,
                  skippedCount,
                  partialFailureAtRow: slice[0]!.csvRowNum,
                },
              }).catch(() => {});
            }
            if (err instanceof Error && err.message.includes("CHECK constraint failed")) {
              return c.json(
                {
                  error:
                    committedCount > 0
                      ? `Import partially committed ${committedCount} rows before stopping on rows ${slice[0]!.csvRowNum}-${slice[slice.length - 1]!.csvRowNum} (concurrent balance change would push funded balance below zero)`
                      : "Import rejected: concurrent balance change would push funded balance below zero",
                  code: "INSUFFICIENT_FUNDED_BALANCE",
                  committedCount,
                  failedBatchStartRow: slice[0]!.csvRowNum,
                  failedBatchEndRow: slice[slice.length - 1]!.csvRowNum,
                },
                409
              );
            }
            throw err;
          }
        }

        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "ledger.transactions_imported",
          targetType: "transaction_import",
          targetId: null,
          metadata: { importedCount: committedCount, skippedCount },
        });
      }

      return c.json({ ok: true, importedCount: committedCount, skippedCount, errors });
    }
  );

  router.post("/transactions", enforceManifestPolicy("POST /api/ledger/transactions"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createTransactionSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid transaction payload", details: parsed.error.flatten() }, 400);
    }

    // Only sponsor_admin may post signed adjustments (prevents sponsor_member bypassing admin-only void — M3).
    if (parsed.data.txType === "adjustment" && principal.role !== "sponsor_admin") {
      return c.json({ error: "Sponsor admin privileges required for adjustment transactions" }, 403);
    }

    const status = parsed.data.status ?? "posted";
    const deltaRes = computeFundedDelta({
      txType: parsed.data.txType,
      amountCents: parsed.data.amountCents,
      status,
      applyToFunded: parsed.data.applyToFunded,
    });
    if (!deltaRes.ok) {
      return c.json({ error: deltaRes.error }, 400);
    }

    const db = primaryDb(c.env.DB);
    const holding = await db
      .prepare("SELECT id, offering_id, profile_id, funded_cents FROM holdings WHERE id = ?1")
      .bind(parsed.data.holdingId)
      .first<{ id: string; offering_id: string; profile_id: string; funded_cents: number }>();
    if (!holding) {
      return c.json({ error: "Holding not found" }, 404);
    }

    if (holding.funded_cents + deltaRes.delta < 0) {
      return c.json(
        {
          error: "Transaction would reduce holding funded balance below zero",
          code: "INSUFFICIENT_FUNDED_BALANCE",
        },
        409
      );
    }

    const txId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "ledger.transaction_recorded",
      targetType: "transaction",
      targetId: txId,
      metadata: {
        holdingId: holding.id,
        offeringId: holding.offering_id,
        profileId: holding.profile_id,
        txType: parsed.data.txType,
        amountCents: parsed.data.amountCents,
        fundedDeltaCents: deltaRes.delta,
        status,
      },
    });

    const statements: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO transactions (
             id, holding_id, offering_id, profile_id, tx_type, amount_cents, funded_delta_cents,
             effective_date, status, reference, memo, created_by_user_id, created_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`
        )
        .bind(
          txId,
          holding.id,
          holding.offering_id,
          holding.profile_id,
          parsed.data.txType,
          parsed.data.amountCents,
          deltaRes.delta,
          parsed.data.effectiveDate,
          status,
          parsed.data.reference ?? null,
          parsed.data.memo ?? null,
          principal.userId,
          nowIso
        ),
    ];

    if (deltaRes.delta !== 0) {
      // Omit `>= 0` in WHERE so SQLite CHECK (funded_cents >= 0) atomically rolls back the entire batch on race (N1).
      statements.push(
        db
          .prepare("UPDATE holdings SET funded_cents = funded_cents + ?1, updated_at = ?2 WHERE id = ?3")
          .bind(deltaRes.delta, nowIso, holding.id)
      );
    }

    try {
      await db.batch(statements);
    } catch (err) {
      if (err instanceof Error && err.message.includes("CHECK constraint failed")) {
        return c.json(
          {
            error: "Transaction would reduce holding funded balance below zero",
            code: "INSUFFICIENT_FUNDED_BALANCE",
          },
          409
        );
      }
      throw err;
    }
    return c.json({ ok: true, id: txId }, 201);
  });

  router.patch(
    "/transactions/:id",
    enforceManifestPolicy("PATCH /api/ledger/transactions/:id"),
    async (c) => {
      const principal = c.get("principal")!;
      const txId = c.req.param("id");
      const parsed = updateTransactionSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid transaction update payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare(
          `SELECT t.id, t.holding_id, t.tx_type, t.amount_cents, t.status, t.funded_delta_cents, h.funded_cents
           FROM transactions t
           INNER JOIN holdings h ON h.id = t.holding_id
           WHERE t.id = ?1`
        )
        .bind(txId)
        .first<{
          id: string;
          holding_id: string;
          tx_type: (typeof TX_TYPES)[number];
          amount_cents: number;
          status: string;
          funded_delta_cents: number;
          funded_cents: number;
        }>();
      if (!existing) {
        return c.json({ error: "Transaction not found" }, 404);
      }

      // Transition pending -> posted (L8) with strictly unique per-request post_token guard
      if (parsed.data.status === "posted") {
        if (existing.status !== "pending") {
          return c.json({ error: `Cannot post a transaction in '${existing.status}' status` }, 409);
        }
        const deltaRes = computeFundedDelta({
          txType: existing.tx_type,
          amountCents: existing.amount_cents,
          status: "posted",
          applyToFunded: parsed.data.applyToFunded,
        });
        if (!deltaRes.ok) {
          return c.json({ error: deltaRes.error }, 400);
        }
        if (existing.funded_cents + deltaRes.delta < 0) {
          return c.json(
            { error: "Posting this transaction would reduce holding funded balance below zero" },
            409
          );
        }

        const postToken = crypto.randomUUID();
        const nowIso = new Date().toISOString();
        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "ledger.transaction_posted",
          targetType: "transaction",
          targetId: txId,
          metadata: {
            holdingId: existing.holding_id,
            amountCents: existing.amount_cents,
            fundedDeltaCents: deltaRes.delta,
          },
        });

        const statements: D1PreparedStatement[] = [
          db
            .prepare(
              `UPDATE transactions
               SET status = 'posted',
                   funded_delta_cents = ?1,
                   post_token = ?2,
                   reference = COALESCE(?3, reference),
                   memo = COALESCE(?4, memo)
               WHERE id = ?5 AND status = 'pending'`
            )
            .bind(
              deltaRes.delta,
              postToken,
              parsed.data.reference ?? null,
              parsed.data.memo ?? null,
              txId
            ),
        ];
        if (deltaRes.delta !== 0) {
          // Let CHECK (funded_cents >= 0) abort the entire batch atomically on concurrent balance change (N1).
          statements.push(
            db
              .prepare(
                `UPDATE holdings
                 SET funded_cents = funded_cents + ?1, updated_at = ?2
                 WHERE id = ?3
                   AND EXISTS (SELECT 1 FROM transactions WHERE id = ?4 AND post_token = ?5)`
              )
              .bind(deltaRes.delta, nowIso, existing.holding_id, txId, postToken)
          );
        }
        let batchRes;
        try {
          batchRes = await db.batch(statements);
        } catch (err) {
          if (err instanceof Error && err.message.includes("CHECK constraint failed")) {
            return c.json(
              {
                error: "Posting this transaction would reduce holding funded balance below zero",
                code: "INSUFFICIENT_FUNDED_BALANCE",
              },
              409
            );
          }
          throw err;
        }
        if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
          return c.json({ error: "Transaction was already updated concurrently" }, 409);
        }
        return c.json({ ok: true });
      }

      // Transition pending/posted -> voided with strictly single-use void_token & observed-status CAS (L1, N1)
      if (parsed.data.status === "voided") {
        if (existing.status === "voided") {
          return c.json({ error: "Transaction is already voided" }, 409);
        }
        if (existing.funded_cents - existing.funded_delta_cents < 0) {
          return c.json(
            {
              error:
                "Cannot void this contribution while subsequent return-of-capital entries depend on its funded balance; void dependent entries first",
              code: "INSUFFICIENT_FUNDED_BALANCE",
            },
            409
          );
        }

        const voidToken = crypto.randomUUID();
        const nowIso = new Date().toISOString();

        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "ledger.transaction_voided",
          targetType: "transaction",
          targetId: txId,
          metadata: {
            previousStatus: existing.status,
            holdingId: existing.holding_id,
            reversedFundedDeltaCents: existing.funded_delta_cents,
          },
        });

        const statements: D1PreparedStatement[] = [
          db
            .prepare(
              `UPDATE transactions
               SET status = 'voided',
                   voided_at = ?1,
                   void_token = ?2,
                   reference = COALESCE(?3, reference),
                   memo = COALESCE(?4, memo)
               WHERE id = ?5 AND status = ?6`
            )
            .bind(
              nowIso,
              voidToken,
              parsed.data.reference ?? null,
              parsed.data.memo ?? null,
              txId,
              existing.status
            ),
        ];

        if (existing.funded_delta_cents !== 0) {
          // Let CHECK (funded_cents >= 0) abort the entire batch atomically on concurrent balance change (N1).
          statements.push(
            db
              .prepare(
                `UPDATE holdings
                 SET funded_cents = funded_cents - ?1, updated_at = ?2
                 WHERE id = ?3
                   AND EXISTS (SELECT 1 FROM transactions WHERE id = ?4 AND void_token = ?5)`
              )
              .bind(existing.funded_delta_cents, nowIso, existing.holding_id, txId, voidToken)
          );
        }

        let batchRes;
        try {
          batchRes = await db.batch(statements);
        } catch (err) {
          if (err instanceof Error && err.message.includes("CHECK constraint failed")) {
            return c.json(
              {
                error:
                  "Cannot void this transaction because holding funded balance would drop below zero",
                code: "INSUFFICIENT_FUNDED_BALANCE",
              },
              409
            );
          }
          throw err;
        }
        if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
          return c.json({ error: "Transaction status changed concurrently; retry void" }, 409);
        }
        return c.json({ ok: true });
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "ledger.transaction_updated",
        targetType: "transaction",
        targetId: txId,
        metadata: { fields: Object.keys(parsed.data) },
      });

      const sets: string[] = [];
      const binds: unknown[] = [];
      if (parsed.data.reference !== undefined) {
        binds.push(parsed.data.reference);
        sets.push(`reference = ?${binds.length}`);
      }
      if (parsed.data.memo !== undefined) {
        binds.push(parsed.data.memo);
        sets.push(`memo = ?${binds.length}`);
      }
      if (sets.length > 0) {
        binds.push(txId);
        await db
          .prepare(`UPDATE transactions SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
          .bind(...binds)
          .run();
      }
      return c.json({ ok: true });
    }
  );

  return router;
}
