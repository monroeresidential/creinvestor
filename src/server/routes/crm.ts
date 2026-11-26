import { Hono } from "hono";
import { z } from "zod";
import { decryptField, encryptField, type KeyRing } from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import {
  DEFAULT_BANK_COOLING_OFF_HOURS,
  evaluatePayoutAddressEligibility,
  sendPayoutAddressChangeFraudAlerts,
} from "@server/security/bank-controls";
import {
  formatCentsDecimal,
  parseCsvText,
  parseDollarsToCents,
  readCsvImportPayload,
  serializeCsv,
} from "@server/security/csv";
import { sanitizeEmailHeaderText, sendDirectTransactionalEmail } from "@server/security/direct-email";
import { escapeHtmlText } from "@server/security/html-sanitize";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { generateOpaqueToken } from "@server/security/sessions";
import { sha256Hex } from "@server/security/totp";
import { scheduleSignedWebhooks } from "@server/security/webhooks";

const CONTACT_STATUSES = [
  "lead",
  "prospect",
  "active_investor",
  "past_investor",
  "inactive",
] as const;

const ENTITY_TYPES = [
  "individual",
  "joint",
  "llc",
  "lp",
  "trust",
  "sdira",
  "corp",
  "other",
] as const;

const TAX_ID_TYPES = ["ssn", "ein"] as const;
const DISTRIBUTION_PREFS = ["ach", "check", "reinvest"] as const;
const SHARE_PERMISSIONS = ["viewer", "cpa_tax_only", "co_signer"] as const;
const ACCREDITATION_RULES = [
  "506b_self_certified",
  "506c_verified",
  "qualified_purchaser",
  "non_accredited",
] as const;
const ACCREDITATION_STATUSES = ["pending", "verified", "expired", "rejected"] as const;
const TASK_STATUSES = ["open", "in_progress", "completed", "cancelled"] as const;
const TASK_PRIORITIES = ["low", "normal", "high", "urgent"] as const;
const ACTIVITY_TYPES = [
  "note",
  "call",
  "email",
  "meeting",
  "stage_change",
  "accreditation",
  "ledger",
  "system",
] as const;

const createContactSchema = z.object({
  firstName: z.string().trim().min(1).max(100),
  lastName: z.string().trim().min(1).max(100),
  email: z.string().trim().email().max(254),
  phone: z.string().trim().max(40).nullable().optional(),
  company: z.string().trim().max(150).nullable().optional(),
  title: z.string().trim().max(120).nullable().optional(),
  status: z.enum(CONTACT_STATUSES).optional(),
  ownerUserId: z.string().uuid().nullable().optional(),
  leadSource: z.string().trim().max(100).nullable().optional(),
  utmSource: z.string().trim().max(120).nullable().optional(),
  utmMedium: z.string().trim().max(120).nullable().optional(),
  utmCampaign: z.string().trim().max(120).nullable().optional(),
  utmContent: z.string().trim().max(120).nullable().optional(),
  utmTerm: z.string().trim().max(120).nullable().optional(),
  investmentCapacityCents: z.number().int().min(0).max(1_000_000_000_000).nullable().optional(),
  preferredAssetTypes: z.string().trim().max(300).nullable().optional(),
  notes: z.string().max(10_000).nullable().optional(),
  tagIds: z.array(z.string().uuid()).max(50).optional(),
});

const updateContactSchema = createContactSchema.partial();

// TIN fields are intentionally excluded from general profile create/update schemas (M1).
// Setting or clearing a TIN is gated by PUT /api/crm/profiles/:id/tax-id (step_up_sponsor_admin).
const createProfileSchema = z
  .object({
    profileName: z.string().trim().min(1).max(150),
    entityType: z.enum(ENTITY_TYPES),
    legalName: z.string().trim().min(1).max(200),
    addressLine1: z.string().trim().max(200).nullable().optional(),
    addressLine2: z.string().trim().max(200).nullable().optional(),
    city: z.string().trim().max(100).nullable().optional(),
    state: z.string().trim().max(60).nullable().optional(),
    postalCode: z.string().trim().max(30).nullable().optional(),
    country: z.string().trim().min(2).max(2).optional(),
    distributionPreference: z.enum(DISTRIBUTION_PREFS).optional(),
  })
  .strict();

const updateProfileSchema = createProfileSchema
  .partial()
  .extend({
    isActive: z.boolean().optional(),
  })
  .strict();

const putTaxIdSchema = z.union([
  z.object({
    taxId: z.string().trim().min(9).max(20),
    taxIdType: z.enum(TAX_ID_TYPES),
  }),
  z.object({
    taxId: z.null(),
  }),
]);

const createShareSchema = z.object({
  sharedWithUserId: z.string().uuid(),
  permission: z.enum(SHARE_PERMISSIONS),
});

const createAccreditationSchema = z.object({
  profileId: z.string().uuid().nullable().optional(),
  ruleType: z.enum(ACCREDITATION_RULES),
  status: z.enum(ACCREDITATION_STATUSES),
  verifierName: z.string().trim().max(150).nullable().optional(),
  verifiedAt: z.string().datetime().nullable().optional(),
  expiresAt: z.string().datetime().nullable().optional(),
  notes: z.string().max(4000).nullable().optional(),
});

const updateAccreditationSchema = createAccreditationSchema.partial();

const createTagSchema = z.object({
  name: z.string().trim().min(1).max(60),
  color: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .optional(),
});

const createPipelineSchema = z.object({
  name: z.string().trim().min(1).max(100),
  description: z.string().trim().max(500).nullable().optional(),
  stages: z
    .array(
      z.object({
        name: z.string().trim().min(1).max(80),
        color: z
          .string()
          .regex(/^#[0-9a-fA-F]{6}$/)
          .optional(),
      })
    )
    .min(1)
    .max(20),
});

const createPipelineEntrySchema = z.object({
  stageId: z.string().uuid(),
  contactId: z.string().uuid(),
  offeringId: z.string().uuid().nullable().optional(),
  targetCommitmentCents: z.number().int().min(0).max(1_000_000_000_000).nullable().optional(),
  ownerUserId: z.string().uuid().nullable().optional(),
  notes: z.string().max(4000).nullable().optional(),
});

const updatePipelineEntrySchema = z.object({
  stageId: z.string().uuid().optional(),
  offeringId: z.string().uuid().nullable().optional(),
  targetCommitmentCents: z.number().int().min(0).max(1_000_000_000_000).nullable().optional(),
  ownerUserId: z.string().uuid().nullable().optional(),
  position: z.number().int().min(0).max(10_000).optional(),
  notes: z.string().max(4000).nullable().optional(),
});

const createTaskSchema = z.object({
  contactId: z.string().uuid().nullable().optional(),
  offeringId: z.string().uuid().nullable().optional(),
  title: z.string().trim().min(1).max(200),
  description: z.string().max(4000).nullable().optional(),
  status: z.enum(TASK_STATUSES).optional(),
  priority: z.enum(TASK_PRIORITIES).optional(),
  dueAt: z.string().datetime().nullable().optional(),
  assignedToUserId: z.string().uuid().nullable().optional(),
});

const updateTaskSchema = createTaskSchema.partial();

const createActivitySchema = z.object({
  offeringId: z.string().uuid().nullable().optional(),
  activityType: z.enum(ACTIVITY_TYPES),
  subject: z.string().trim().min(1).max(200),
  body: z.string().max(10_000).nullable().optional(),
  occurredAt: z.string().datetime().optional(),
});

function escapeLikePattern(input: string): string {
  return input.replace(/[\\%_]/g, "\\$&");
}

function normalizeTaxIdDigits(raw: string): string | null {
  const digits = raw.replace(/[\s-]/g, "");
  if (!/^\d{9}$/.test(digits)) {
    return null;
  }
  return digits;
}

function formatTaxId(digits: string, taxIdType: string | null): string {
  if (digits.length !== 9) return digits;
  if (taxIdType === "ein") {
    return `${digits.slice(0, 2)}-${digits.slice(2)}`;
  }
  return `${digits.slice(0, 3)}-${digits.slice(3, 5)}-${digits.slice(5)}`;
}

async function resolveUsableKeyRing(env: Env): Promise<KeyRing | null> {
  const state = await resolveKeyRingState(env);
  if (
    state.status === "ok" ||
    state.status === "rotation_unregistered" ||
    state.status === "rotation_pending" ||
    state.status === "rotation_in_progress"
  ) {
    return state.ring;
  }
  return null;
}

function parseOptionalIntQuery(raw: string | undefined): number | null {
  if (!raw || raw.trim() === "") return null;
  if (!/^-?\d+$/.test(raw.trim())) return null;
  const n = Number(raw.trim());
  return Number.isSafeInteger(n) ? n : null;
}

function computeEffectiveAccreditationStatus(
  status: string | null,
  expiresAt: string | null,
  nowMs: number
): string | null {
  if (!status) return null;
  if (status === "verified" && expiresAt) {
    const expMs = Date.parse(expiresAt);
    if (!Number.isNaN(expMs) && expMs <= nowMs) {
      return "expired";
    }
  }
  return status;
}

async function verifyUserExists(
  db: D1DatabaseSession | D1Database,
  userId: string
): Promise<boolean> {
  const row = await db.prepare("SELECT id FROM users WHERE id = ?1").bind(userId).first<{ id: string }>();
  return Boolean(row);
}

async function verifyOfferingExists(
  db: D1DatabaseSession | D1Database,
  offeringId: string
): Promise<boolean> {
  const row = await db
    .prepare("SELECT id FROM offerings WHERE id = ?1")
    .bind(offeringId)
    .first<{ id: string }>();
  return Boolean(row);
}

interface ContactListRow {
  id: string;
  user_id: string | null;
  first_name: string;
  last_name: string;
  full_name: string;
  email: string;
  phone: string | null;
  company: string | null;
  title: string | null;
  status: string;
  owner_user_id: string | null;
  owner_name: string | null;
  lead_source: string | null;
  utm_source: string | null;
  utm_medium: string | null;
  utm_campaign: string | null;
  utm_content: string | null;
  utm_term: string | null;
  investment_capacity_cents: number | null;
  preferred_asset_types: string | null;
  notes: string | null;
  email_opt_out: number;
  aum_cents: number;
  profile_count: number;
  latest_acc_status: string | null;
  latest_acc_rule_type: string | null;
  latest_acc_expires_at: string | null;
  created_at: string;
  updated_at: string;
}

async function queryFilteredContacts(
  db: D1DatabaseSession | D1Database,
  query: URLSearchParams,
  options?: { maxLimit?: number }
): Promise<{
  contacts: Array<
    ContactListRow & {
      effective_accreditation_status: string | null;
      tags: Array<{ id: string; name: string; color: string }>;
    }
  >;
  total: number;
}> {
  const where: string[] = [];
  const params: unknown[] = [];
  const bind = (val: unknown): string => {
    params.push(val);
    return `?${params.length}`;
  };

  const q = query.get("q")?.trim();
  if (q) {
    const like = `%${escapeLikePattern(q.toLowerCase())}%`;
    const p = bind(like);
    where.push(
      `(LOWER(c.full_name) LIKE ${p} ESCAPE '\\' OR LOWER(c.email) LIKE ${p} ESCAPE '\\' OR LOWER(COALESCE(c.company, '')) LIKE ${p} ESCAPE '\\')`
    );
  }

  const status = query.get("status")?.trim();
  if (status && (CONTACT_STATUSES as readonly string[]).includes(status)) {
    where.push(`c.status = ${bind(status)}`);
  }

  const ownerUserId = query.get("ownerUserId")?.trim();
  if (ownerUserId) {
    where.push(`c.owner_user_id = ${bind(ownerUserId)}`);
  }

  const tagId = query.get("tagId")?.trim();
  if (tagId) {
    where.push(
      `EXISTS (SELECT 1 FROM contact_tags ct WHERE ct.contact_id = c.id AND ct.tag_id = ${bind(tagId)})`
    );
  }

  const utmSource = query.get("utmSource")?.trim();
  if (utmSource) {
    where.push(`LOWER(COALESCE(c.utm_source, '')) = LOWER(${bind(utmSource)})`);
  }

  const utmCampaign = query.get("utmCampaign")?.trim();
  if (utmCampaign) {
    where.push(`LOWER(COALESCE(c.utm_campaign, '')) = LOWER(${bind(utmCampaign)})`);
  }

  const minCap = parseOptionalIntQuery(query.get("minCapacityCents") ?? undefined);
  if (minCap !== null) {
    where.push(`COALESCE(c.investment_capacity_cents, 0) >= ${bind(minCap)}`);
  }

  const maxCap = parseOptionalIntQuery(query.get("maxCapacityCents") ?? undefined);
  if (maxCap !== null) {
    where.push(`COALESCE(c.investment_capacity_cents, 0) <= ${bind(maxCap)}`);
  }

  const minAum = parseOptionalIntQuery(query.get("minAumCents") ?? undefined);
  const aumExpr = `COALESCE((SELECT SUM(h.funded_cents) FROM holdings h INNER JOIN investor_profiles ip ON ip.id = h.profile_id WHERE ip.contact_id = c.id AND h.status IN ('committed', 'active')), 0)`;
  if (minAum !== null) {
    where.push(`${aumExpr} >= ${bind(minAum)}`);
  }

  const accStatusFilter = query.get("accreditationStatus")?.trim();
  const nowIso = new Date().toISOString();
  if (accStatusFilter && (ACCREDITATION_STATUSES as readonly string[]).includes(accStatusFilter)) {
    if (accStatusFilter === "expired") {
      where.push(
        `EXISTS (
          SELECT 1 FROM accreditations a
          WHERE a.id = (SELECT id FROM accreditations WHERE contact_id = c.id ORDER BY created_at DESC LIMIT 1)
            AND (a.status = 'expired' OR (a.status = 'verified' AND a.expires_at IS NOT NULL AND a.expires_at <= ${bind(nowIso)}))
        )`
      );
    } else if (accStatusFilter === "verified") {
      where.push(
        `EXISTS (
          SELECT 1 FROM accreditations a
          WHERE a.id = (SELECT id FROM accreditations WHERE contact_id = c.id ORDER BY created_at DESC LIMIT 1)
            AND a.status = 'verified'
            AND (a.expires_at IS NULL OR a.expires_at > ${bind(nowIso)})
        )`
      );
    } else {
      where.push(
        `EXISTS (
          SELECT 1 FROM accreditations a
          WHERE a.id = (SELECT id FROM accreditations WHERE contact_id = c.id ORDER BY created_at DESC LIMIT 1)
            AND a.status = ${bind(accStatusFilter)}
        )`
      );
    }
  }

  const whereClause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
  const limitRaw = parseOptionalIntQuery(query.get("limit") ?? undefined);
  const offsetRaw = parseOptionalIntQuery(query.get("offset") ?? undefined);
  const maxLimit = options?.maxLimit ?? 500;
  const limit = Math.min(Math.max(limitRaw ?? 100, 1), maxLimit);
  const offset = Math.max(offsetRaw ?? 0, 0);

  const countRow = await db
    .prepare(`SELECT COUNT(*) AS total FROM contacts c ${whereClause}`)
    .bind(...params)
    .first<{ total: number }>();

  const listParams = [...params, limit, offset];
  const limitIdx = params.length + 1;
  const offsetIdx = params.length + 2;

  const { results: rows } = await db
    .prepare(
      `SELECT
         c.id, c.user_id, c.first_name, c.last_name, c.full_name, c.email, c.phone, c.company, c.title,
         c.status, c.owner_user_id, u.full_name AS owner_name,
         c.lead_source, c.utm_source, c.utm_medium, c.utm_campaign, c.utm_content, c.utm_term,
         c.investment_capacity_cents, c.preferred_asset_types, c.notes, c.email_opt_out,
         ${aumExpr} AS aum_cents,
         (SELECT COUNT(*) FROM investor_profiles ip WHERE ip.contact_id = c.id) AS profile_count,
         (SELECT a.status FROM accreditations a WHERE a.contact_id = c.id ORDER BY a.created_at DESC LIMIT 1) AS latest_acc_status,
         (SELECT a.rule_type FROM accreditations a WHERE a.contact_id = c.id ORDER BY a.created_at DESC LIMIT 1) AS latest_acc_rule_type,
         (SELECT a.expires_at FROM accreditations a WHERE a.contact_id = c.id ORDER BY a.created_at DESC LIMIT 1) AS latest_acc_expires_at,
         c.created_at, c.updated_at
       FROM contacts c
       LEFT JOIN users u ON u.id = c.owner_user_id
       ${whereClause}
       ORDER BY c.created_at DESC
       LIMIT ?${limitIdx} OFFSET ?${offsetIdx}`
    )
    .bind(...listParams)
    .all<ContactListRow>();

  const tagMap = new Map<string, Array<{ id: string; name: string; color: string }>>();
  if (rows.length > 0) {
    const IN_CHUNK = 80;
    for (let start = 0; start < rows.length; start += IN_CHUNK) {
      const slice = rows.slice(start, start + IN_CHUNK);
      const placeholders = slice.map((_, i) => `?${i + 1}`).join(", ");
      const { results: tagRows } = await db
        .prepare(
          `SELECT ct.contact_id, t.id, t.name, t.color
           FROM contact_tags ct
           INNER JOIN tags t ON t.id = ct.tag_id
           WHERE ct.contact_id IN (${placeholders})
           ORDER BY t.name ASC`
        )
        .bind(...slice.map((r) => r.id))
        .all<{ contact_id: string; id: string; name: string; color: string }>();

      for (const tr of tagRows) {
        const arr = tagMap.get(tr.contact_id) ?? [];
        arr.push({ id: tr.id, name: tr.name, color: tr.color });
        tagMap.set(tr.contact_id, arr);
      }
    }
  }

  const nowMs = Date.parse(nowIso);
  return {
    total: countRow?.total ?? 0,
    contacts: rows.map((r) => ({
      ...r,
      effective_accreditation_status: computeEffectiveAccreditationStatus(
        r.latest_acc_status,
        r.latest_acc_expires_at,
        nowMs
      ),
      tags: tagMap.get(r.id) ?? [],
    })),
  };
}

export function createCrmRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // ─────────────────────────────── CONTACTS ───────────────────────────────

  router.get("/contacts", enforceManifestPolicy("GET /api/crm/contacts"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const result = await queryFilteredContacts(db, url.searchParams);
    return c.json(result);
  });

  router.post("/contacts", enforceManifestPolicy("POST /api/crm/contacts"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createContactSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid contact payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const email = parsed.data.email.toLowerCase();
    const existing = await db
      .prepare("SELECT id FROM contacts WHERE email = ?1")
      .bind(email)
      .first<{ id: string }>();
    if (existing) {
      return c.json({ error: "A contact with this email already exists" }, 409);
    }

    if (parsed.data.ownerUserId && !(await verifyUserExists(db, parsed.data.ownerUserId))) {
      return c.json({ error: "Specified ownerUserId does not exist" }, 400);
    }

    const contactId = crypto.randomUUID();
    const fullName = `${parsed.data.firstName} ${parsed.data.lastName}`.trim();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.contact_created",
      targetType: "contact",
      targetId: contactId,
      metadata: { status: parsed.data.status ?? "lead" },
    });

    const statements: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO contacts (
             id, first_name, last_name, full_name, email, phone, company, title,
             status, owner_user_id, lead_source, utm_source, utm_medium, utm_campaign,
             utm_content, utm_term, investment_capacity_cents, preferred_asset_types,
             notes, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?20)`
        )
        .bind(
          contactId,
          parsed.data.firstName,
          parsed.data.lastName,
          fullName,
          email,
          parsed.data.phone ?? null,
          parsed.data.company ?? null,
          parsed.data.title ?? null,
          parsed.data.status ?? "lead",
          parsed.data.ownerUserId ?? principal.userId,
          parsed.data.leadSource ?? null,
          parsed.data.utmSource ?? null,
          parsed.data.utmMedium ?? null,
          parsed.data.utmCampaign ?? null,
          parsed.data.utmContent ?? null,
          parsed.data.utmTerm ?? null,
          parsed.data.investmentCapacityCents ?? null,
          parsed.data.preferredAssetTypes ?? null,
          parsed.data.notes ?? null,
          nowIso
        ),
    ];

    if (parsed.data.tagIds && parsed.data.tagIds.length > 0) {
      const uniqueTagIds = [...new Set(parsed.data.tagIds)];
      for (const tagId of uniqueTagIds) {
        statements.push(
          db
            .prepare(
              `INSERT OR IGNORE INTO contact_tags (contact_id, tag_id, created_at)
               SELECT ?1, id, ?3 FROM tags WHERE id = ?2`
            )
            .bind(contactId, tagId, nowIso)
        );
      }
    }

    await db.batch(statements);

    await scheduleSignedWebhooks(c, db, "contact.created", {
      contactId,
      status: parsed.data.status ?? "lead",
    });

    return c.json({ ok: true, id: contactId }, 201);
  });

  // Formula-injection-safe CSV export with explicit truncation headers (L2; zero full TINs!)
  router.get(
    "/contacts/export.csv",
    enforceManifestPolicy("GET /api/crm/contacts/export.csv"),
    async (c) => {
      const principal = c.get("principal")!;
      const db = primaryDb(c.env.DB);
      const url = new URL(c.req.url);
      const exportParams = new URLSearchParams(url.searchParams);
      exportParams.set("limit", "2000");
      if (!exportParams.has("offset")) {
        exportParams.set("offset", "0");
      }

      const { contacts, total } = await queryFilteredContacts(db, exportParams, { maxLimit: 2000 });
      const offsetNum = Math.max(parseOptionalIntQuery(exportParams.get("offset") ?? undefined) ?? 0, 0);
      const truncated = offsetNum + contacts.length < total;

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.contacts_exported",
        targetType: "contact_export",
        targetId: null,
        metadata: { rowCount: contacts.length, totalRows: total, truncated },
      });

      const headers = [
        "id",
        "first_name",
        "last_name",
        "email",
        "phone",
        "company",
        "title",
        "status",
        "lead_source",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "investment_capacity_dollars",
        "aum_dollars",
        "accreditation_status",
        "tags",
        "notes",
      ];

      const rows = contacts.map((ct) => [
        ct.id,
        ct.first_name,
        ct.last_name,
        ct.email,
        ct.phone ?? "",
        ct.company ?? "",
        ct.title ?? "",
        ct.status,
        ct.lead_source ?? "",
        ct.utm_source ?? "",
        ct.utm_medium ?? "",
        ct.utm_campaign ?? "",
        ct.investment_capacity_cents !== null
          ? formatCentsDecimal(ct.investment_capacity_cents)
          : "",
        formatCentsDecimal(ct.aum_cents),
        ct.effective_accreditation_status ?? "",
        ct.tags.map((t) => t.name).join("; "),
        ct.notes ?? "",
      ]);

      const csv = serializeCsv(headers, rows);
      return new Response(csv, {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="creinvestor-contacts.csv"',
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
          "X-Export-Total-Rows": String(total),
          "X-Export-Truncated": String(truncated),
        },
      });
    }
  );

  router.post(
    "/contacts/import-csv",
    enforceManifestPolicy("POST /api/crm/contacts/import-csv"),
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
      const nowIso = new Date().toISOString();
      const errors: Array<{ row: number; error: string }> = [];
      let importedCount = 0;
      let skippedCount = 0;

      const validRows: Array<{
        csvRowNum: number;
        id: string;
        firstName: string;
        lastName: string;
        fullName: string;
        email: string;
        phone: string | null;
        company: string | null;
        title: string | null;
        status: (typeof CONTACT_STATUSES)[number];
        leadSource: string | null;
        utmSource: string | null;
        utmMedium: string | null;
        utmCampaign: string | null;
        investmentCapacityCents: number | null;
        notes: string | null;
      }> = [];

      const seenEmails = new Set<string>();
      for (let i = 0; i < parsedCsv.rows.length; i++) {
        const rowNum = i + 2;
        const r = parsedCsv.rows[i]!;
        const email = (r.email ?? "").trim().toLowerCase();
        const firstName = (r.first_name ?? r.firstname ?? "").trim();
        const lastName = (r.last_name ?? r.lastname ?? "").trim();
        const statusRaw = (r.status ?? "lead").trim().toLowerCase();
        if (statusRaw !== "" && !(CONTACT_STATUSES as readonly string[]).includes(statusRaw)) {
          errors.push({ row: rowNum, error: `Invalid contact status: ${statusRaw}` });
          skippedCount += 1;
          continue;
        }
        const status = (statusRaw || "lead") as (typeof CONTACT_STATUSES)[number];

        let capacityCents: number | null = null;
        const capRaw = r.investment_capacity_dollars ?? r.investment_capacity ?? "";
        if (capRaw !== "") {
          const cents = parseDollarsToCents(capRaw);
          if (cents === null || cents < 0) {
            errors.push({ row: rowNum, error: `Invalid investment_capacity_dollars: ${capRaw}` });
            skippedCount += 1;
            continue;
          }
          capacityCents = cents;
        }

        const candidate = createContactSchema.safeParse({
          firstName,
          lastName,
          email,
          phone: r.phone || null,
          company: r.company || null,
          title: r.title || null,
          status,
          leadSource: r.lead_source || null,
          utmSource: r.utm_source || null,
          utmMedium: r.utm_medium || null,
          utmCampaign: r.utm_campaign || null,
          investmentCapacityCents: capacityCents,
          notes: r.notes || null,
        });

        if (!candidate.success) {
          errors.push({
            row: rowNum,
            error: "Missing or invalid required fields (first_name, last_name, email)",
          });
          skippedCount += 1;
          continue;
        }
        if (seenEmails.has(email)) {
          errors.push({ row: rowNum, error: `Duplicate email in CSV: ${email}` });
          skippedCount += 1;
          continue;
        }
        seenEmails.add(email);
        validRows.push({
          csvRowNum: rowNum,
          id: crypto.randomUUID(),
          firstName: candidate.data.firstName,
          lastName: candidate.data.lastName,
          fullName: `${candidate.data.firstName} ${candidate.data.lastName}`.trim(),
          email,
          phone: candidate.data.phone ?? null,
          company: candidate.data.company ?? null,
          title: candidate.data.title ?? null,
          status: candidate.data.status ?? "lead",
          leadSource: candidate.data.leadSource ?? null,
          utmSource: candidate.data.utmSource ?? null,
          utmMedium: candidate.data.utmMedium ?? null,
          utmCampaign: candidate.data.utmCampaign ?? null,
          investmentCapacityCents: candidate.data.investmentCapacityCents ?? null,
          notes: candidate.data.notes ?? null,
        });
      }

      if (validRows.length > 0) {
        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "crm.contacts_imported",
          targetType: "contact_import",
          targetId: null,
          metadata: { attemptedRows: validRows.length, validationErrors: errors.length },
        });

        const BATCH_CHUNK = 100;
        for (let start = 0; start < validRows.length; start += BATCH_CHUNK) {
          const slice = validRows.slice(start, start + BATCH_CHUNK);
          const statements = slice.map((vr) =>
            db
              .prepare(
                `INSERT OR IGNORE INTO contacts (
                   id, first_name, last_name, full_name, email, phone, company, title,
                   status, owner_user_id, lead_source, utm_source, utm_medium, utm_campaign,
                   investment_capacity_cents, notes, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)`
              )
              .bind(
                vr.id,
                vr.firstName,
                vr.lastName,
                vr.fullName,
                vr.email,
                vr.phone,
                vr.company,
                vr.title,
                vr.status,
                principal.userId,
                vr.leadSource,
                vr.utmSource,
                vr.utmMedium,
                vr.utmCampaign,
                vr.investmentCapacityCents,
                vr.notes,
                nowIso
              )
          );

          const batchResults = await db.batch(statements);
          for (let idx = 0; idx < batchResults.length; idx++) {
            if ((batchResults[idx]?.meta?.changes ?? 0) === 1) {
              importedCount += 1;
            } else {
              skippedCount += 1;
              errors.push({
                row: slice[idx]!.csvRowNum,
                error: `Email already exists in CRM: ${slice[idx]!.email}`,
              });
            }
          }
        }
      }

      return c.json({ ok: true, importedCount, skippedCount, errors });
    }
  );

  router.get("/contacts/:id", enforceManifestPolicy("GET /api/crm/contacts/:id"), async (c) => {
    const db = primaryDb(c.env.DB);
    const id = c.req.param("id");

    const contact = await db
      .prepare(
        `SELECT
           c.*, u.full_name AS owner_name
         FROM contacts c
         LEFT JOIN users u ON u.id = c.owner_user_id
         WHERE c.id = ?1`
      )
      .bind(id)
      .first<Record<string, unknown>>();

    if (!contact) {
      return c.json({ error: "Contact not found" }, 404);
    }

    const [profilesRes, sharesRes, accRes, tagsRes, tasksRes, activitiesRes, holdingsRes] =
      await Promise.all([
        // NEVER return tax_id_enc! Only masked metadata (tax_id_type, tax_id_last4, has_tax_id).
        db
          .prepare(
            `SELECT
               id, contact_id, profile_name, entity_type, legal_name,
               tax_id_type, tax_id_last4,
               CASE WHEN tax_id_enc IS NOT NULL THEN 1 ELSE 0 END AS has_tax_id,
               address_line1, address_line2, city, state, postal_code, country,
               distribution_preference, payout_address_cooling_off_until,
               is_active, created_at, updated_at
             FROM investor_profiles WHERE contact_id = ?1 ORDER BY created_at ASC`
          )
          .bind(id)
          .all<{
            id: string;
            payout_address_cooling_off_until: string | null;
            [key: string]: unknown;
          }>(),
        db
          .prepare(
            `SELECT
               ps.id, ps.profile_id, ps.shared_with_user_id, ps.permission,
               ps.granted_by_user_id, ps.revoked_at, ps.created_at,
               u.email AS shared_with_email, u.full_name AS shared_with_name
             FROM profile_shares ps
             INNER JOIN investor_profiles p ON p.id = ps.profile_id
             INNER JOIN users u ON u.id = ps.shared_with_user_id
             WHERE p.contact_id = ?1 AND ps.revoked_at IS NULL
             ORDER BY ps.created_at DESC`
          )
          .bind(id)
          .all(),
        db
          .prepare(
            "SELECT * FROM accreditations WHERE contact_id = ?1 ORDER BY created_at DESC"
          )
          .bind(id)
          .all<{
            id: string;
            status: string;
            expires_at: string | null;
            [key: string]: unknown;
          }>(),
        db
          .prepare(
            `SELECT t.id, t.name, t.color
             FROM contact_tags ct
             INNER JOIN tags t ON t.id = ct.tag_id
             WHERE ct.contact_id = ?1 ORDER BY t.name ASC`
          )
          .bind(id)
          .all(),
        db
          .prepare("SELECT * FROM tasks WHERE contact_id = ?1 ORDER BY due_at ASC, created_at DESC")
          .bind(id)
          .all(),
        db
          .prepare(
            `SELECT a.*, u.full_name AS created_by_name
             FROM activities a
             LEFT JOIN users u ON u.id = a.created_by_user_id
             WHERE a.contact_id = ?1 ORDER BY a.occurred_at DESC LIMIT 100`
          )
          .bind(id)
          .all(),
        db
          .prepare(
            `SELECT
               h.*, o.name AS offering_name, oc.name AS offering_class_name, p.profile_name
             FROM holdings h
             INNER JOIN investor_profiles p ON p.id = h.profile_id
             INNER JOIN offerings o ON o.id = h.offering_id
             LEFT JOIN offering_classes oc ON oc.id = h.offering_class_id
             WHERE p.contact_id = ?1 ORDER BY h.created_at DESC`
          )
          .bind(id)
          .all<{ funded_cents: number; status: string; [key: string]: unknown }>(),
      ]);

    const nowMs = Date.now();
    const aumCents = holdingsRes.results
      .filter((h) => h.status === "committed" || h.status === "active")
      .reduce((acc, h) => acc + h.funded_cents, 0);

    return c.json({
      contact,
      aumCents,
      profiles: profilesRes.results.map((p) => {
        const addrElig = evaluatePayoutAddressEligibility(p.payout_address_cooling_off_until, nowMs);
        return {
          ...p,
          check_payout_eligible: addrElig.eligible,
          check_payout_hold_reason: addrElig.holdReason,
        };
      }),
      profileShares: sharesRes.results,
      accreditations: accRes.results.map((a) => ({
        ...a,
        effective_status: computeEffectiveAccreditationStatus(a.status, a.expires_at, nowMs),
      })),
      tags: tagsRes.results,
      tasks: tasksRes.results,
      activities: activitiesRes.results,
      holdings: holdingsRes.results,
    });
  });

  router.patch("/contacts/:id", enforceManifestPolicy("PATCH /api/crm/contacts/:id"), async (c) => {
    const principal = c.get("principal")!;
    const id = c.req.param("id");
    const parsed = updateContactSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid contact update payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare("SELECT id, first_name, last_name, email FROM contacts WHERE id = ?1")
      .bind(id)
      .first<{ id: string; first_name: string; last_name: string; email: string }>();
    if (!existing) {
      return c.json({ error: "Contact not found" }, 404);
    }

    if (parsed.data.email && parsed.data.email.toLowerCase() !== existing.email) {
      const dup = await db
        .prepare("SELECT id FROM contacts WHERE email = ?1 AND id != ?2")
        .bind(parsed.data.email.toLowerCase(), id)
        .first<{ id: string }>();
      if (dup) {
        return c.json({ error: "Another contact already uses this email" }, 409);
      }
    }

    if (parsed.data.ownerUserId && !(await verifyUserExists(db, parsed.data.ownerUserId))) {
      return c.json({ error: "Specified ownerUserId does not exist" }, 400);
    }

    const nowIso = new Date().toISOString();
    const sets: string[] = ["updated_at = ?1"];
    const binds: unknown[] = [nowIso];
    const addSet = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };

    const nextFirst = parsed.data.firstName ?? existing.first_name;
    const nextLast = parsed.data.lastName ?? existing.last_name;
    if (parsed.data.firstName !== undefined) addSet("first_name", nextFirst);
    if (parsed.data.lastName !== undefined) addSet("last_name", nextLast);
    if (parsed.data.firstName !== undefined || parsed.data.lastName !== undefined) {
      addSet("full_name", `${nextFirst} ${nextLast}`.trim());
    }
    if (parsed.data.email !== undefined) addSet("email", parsed.data.email.toLowerCase());
    if (parsed.data.phone !== undefined) addSet("phone", parsed.data.phone);
    if (parsed.data.company !== undefined) addSet("company", parsed.data.company);
    if (parsed.data.title !== undefined) addSet("title", parsed.data.title);
    if (parsed.data.status !== undefined) addSet("status", parsed.data.status);
    if (parsed.data.ownerUserId !== undefined) addSet("owner_user_id", parsed.data.ownerUserId);
    if (parsed.data.leadSource !== undefined) addSet("lead_source", parsed.data.leadSource);
    if (parsed.data.utmSource !== undefined) addSet("utm_source", parsed.data.utmSource);
    if (parsed.data.utmMedium !== undefined) addSet("utm_medium", parsed.data.utmMedium);
    if (parsed.data.utmCampaign !== undefined) addSet("utm_campaign", parsed.data.utmCampaign);
    if (parsed.data.utmContent !== undefined) addSet("utm_content", parsed.data.utmContent);
    if (parsed.data.utmTerm !== undefined) addSet("utm_term", parsed.data.utmTerm);
    if (parsed.data.investmentCapacityCents !== undefined) {
      addSet("investment_capacity_cents", parsed.data.investmentCapacityCents);
    }
    if (parsed.data.preferredAssetTypes !== undefined) {
      addSet("preferred_asset_types", parsed.data.preferredAssetTypes);
    }
    if (parsed.data.notes !== undefined) addSet("notes", parsed.data.notes);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.contact_updated",
      targetType: "contact",
      targetId: id,
      metadata: { fields: Object.keys(parsed.data) },
    });

    const emailChanged =
      parsed.data.email !== undefined && parsed.data.email.toLowerCase() !== existing.email;

    binds.push(id);
    const statements: D1PreparedStatement[] = [
      db.prepare(`UPDATE contacts SET ${sets.join(", ")} WHERE id = ?${binds.length}`).bind(...binds),
    ];

    // M1: Revoke all pending invites whenever a contact's email changes so an old link cannot hijack the contact.
    if (emailChanged) {
      statements.push(
        db
          .prepare(
            "UPDATE investor_invites SET revoked_at = ?1 WHERE contact_id = ?2 AND accepted_at IS NULL AND revoked_at IS NULL"
          )
          .bind(nowIso, id)
      );
    }

    if (parsed.data.tagIds !== undefined) {
      statements.push(db.prepare("DELETE FROM contact_tags WHERE contact_id = ?1").bind(id));
      for (const tagId of [...new Set(parsed.data.tagIds)]) {
        statements.push(
          db
            .prepare(
              `INSERT OR IGNORE INTO contact_tags (contact_id, tag_id, created_at)
               SELECT ?1, id, ?3 FROM tags WHERE id = ?2`
            )
            .bind(id, tagId, nowIso)
        );
      }
    }

    await db.batch(statements);
    return c.json({ ok: true });
  });

  router.delete("/contacts/:id", enforceManifestPolicy("DELETE /api/crm/contacts/:id"), async (c) => {
    const principal = c.get("principal")!;
    const id = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const existing = await db
      .prepare("SELECT id FROM contacts WHERE id = ?1")
      .bind(id)
      .first<{ id: string }>();
    if (!existing) {
      return c.json({ error: "Contact not found" }, 404);
    }

    const holdingCount = await db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM holdings h
         INNER JOIN investor_profiles p ON p.id = h.profile_id
         WHERE p.contact_id = ?1`
      )
      .bind(id)
      .first<{ cnt: number }>();
    if ((holdingCount?.cnt ?? 0) > 0) {
      return c.json(
        { error: "Cannot delete contact with existing investment holdings; mark inactive instead" },
        409
      );
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.contact_deleted",
      targetType: "contact",
      targetId: id,
      metadata: null,
    });

    await db.prepare("DELETE FROM contacts WHERE id = ?1").bind(id).run();
    return c.json({ ok: true });
  });

  // Single-use hashed #token= LP portal onboarding invite (Plan v5 Commit 5)
  router.post(
    "/contacts/:id/invite",
    enforceManifestPolicy("POST /api/crm/contacts/:id/invite"),
    async (c) => {
      const principal = c.get("principal")!;
      const contactId = c.req.param("id");
      const db = primaryDb(c.env.DB);

      const contact = await db
        .prepare("SELECT id, user_id, full_name, email FROM contacts WHERE id = ?1")
        .bind(contactId)
        .first<{ id: string; user_id: string | null; full_name: string; email: string }>();
      if (!contact) return c.json({ error: "Contact not found" }, 404);
      if (contact.user_id) {
        return c.json({ error: "Contact already has an active portal account" }, 409);
      }

      const existingUser = await db
        .prepare("SELECT id FROM users WHERE email = ?1")
        .bind(contact.email.toLowerCase())
        .first<{ id: string }>();
      if (existingUser) {
        return c.json(
          { error: "A user account already exists for this contact email" },
          409
        );
      }

      const firm = await db
        .prepare(
          "SELECT firm_name, canonical_domain, sender_email, sender_name FROM firm_settings WHERE id = 'default'"
        )
        .first<{
          firm_name: string | null;
          canonical_domain: string | null;
          sender_email: string | null;
          sender_name: string | null;
        }>();
      if (!firm?.canonical_domain) {
        return c.json({ error: "Canonical domain is not configured" }, 503);
      }

      const rawToken = generateOpaqueToken();
      const tokenHash = await sha256Hex(`invite:${rawToken}`);
      const inviteId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.contact_invited",
        targetType: "contact",
        targetId: contactId,
        metadata: { inviteId, expiresAt: expiresIso },
      });

      await db.batch([
        db
          .prepare(
            "UPDATE investor_invites SET revoked_at = ?1 WHERE contact_id = ?2 AND accepted_at IS NULL AND revoked_at IS NULL"
          )
          .bind(nowIso, contactId),
        db
          .prepare(
            `INSERT INTO investor_invites (id, contact_id, email, token_hash, invited_by_user_id, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
          )
          .bind(
            inviteId,
            contactId,
            contact.email.toLowerCase(),
            tokenHash,
            principal.userId,
            expiresIso,
            nowIso
          ),
      ]);

      const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
      // Fragment (#token=...) keeps invite tokens out of Workers Logs and Referer headers.
      const inviteUrl = `https://${firm.canonical_domain}/invite#token=${encodeURIComponent(rawToken)}`;
      const emailRes = await sendDirectTransactionalEmail(c.env, {
        fromEmail: firm.sender_email,
        fromName: firm.sender_name ?? firmName,
        toEmail: contact.email,
        subject: `${firmName}: You are invited to your Investor Portal`,
        text: `Hello ${contact.full_name},\n\nYou have been invited to create your ${firmName} Investor Portal account.\n\nComplete setup using this single-use link (valid for 7 days):\n${inviteUrl}\n`,
        html: `<p>Hello ${escapeHtmlText(contact.full_name)},</p><p>You have been invited to create your <strong>${escapeHtmlText(
          firmName
        )}</strong> Investor Portal account.</p><p><a href="${escapeHtmlText(
          inviteUrl
        )}">Accept Invite &amp; Set Password</a> (valid for 7 days).</p>`,
      });

      return c.json(
        {
          ok: true,
          inviteId,
          expiresAt: expiresIso,
          emailSent: emailRes.sent,
          emailCode: emailRes.code ?? null,
        },
        201
      );
    }
  );

  // ─────────────────────────────── INVESTOR PROFILES & ENCRYPTED TIN ───────────────────────────────

  router.get("/profiles", enforceManifestPolicy("GET /api/crm/profiles"), async (c) => {
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT
           p.id, p.contact_id, p.profile_name, p.entity_type, p.legal_name,
           p.tax_id_type, p.tax_id_last4,
           CASE WHEN p.tax_id_enc IS NOT NULL THEN 1 ELSE 0 END AS has_tax_id,
           p.distribution_preference, p.payout_address_cooling_off_until, p.is_active,
           ct.full_name AS contact_name, ct.email AS contact_email
         FROM investor_profiles p
         INNER JOIN contacts ct ON ct.id = p.contact_id
         ORDER BY p.profile_name ASC LIMIT 500`
      )
      .all<{
        payout_address_cooling_off_until: string | null;
        [key: string]: unknown;
      }>();
    return c.json({
      profiles: results.map((row) => {
        const addrElig = evaluatePayoutAddressEligibility(row.payout_address_cooling_off_until);
        return {
          ...row,
          check_payout_eligible: addrElig.eligible,
          check_payout_hold_reason: addrElig.holdReason,
        };
      }),
    });
  });

  router.post(
    "/contacts/:id/profiles",
    enforceManifestPolicy("POST /api/crm/contacts/:id/profiles"),
    async (c) => {
      const principal = c.get("principal")!;
      const contactId = c.req.param("id");
      const rawBody = await c.req.json().catch(() => null);
      if (rawBody && typeof rawBody === "object" && ("taxId" in rawBody || "taxIdType" in rawBody)) {
        return c.json(
          {
            error:
              "TIN values must be set via PUT /api/crm/profiles/:id/tax-id with sponsor_admin step-up",
          },
          400
        );
      }
      const parsed = createProfileSchema.safeParse(rawBody);
      if (!parsed.success) {
        return c.json({ error: "Invalid investor profile payload", details: parsed.error.flatten() }, 400);
      }

      const db = primaryDb(c.env.DB);
      const contact = await db
        .prepare("SELECT id FROM contacts WHERE id = ?1")
        .bind(contactId)
        .first<{ id: string }>();
      if (!contact) {
        return c.json({ error: "Contact not found" }, 404);
      }

      const profileId = crypto.randomUUID();
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.profile_created",
        targetType: "investor_profile",
        targetId: profileId,
        metadata: {
          contactId,
          entityType: parsed.data.entityType,
        },
      });

      const nowIso = new Date().toISOString();
      await db
        .prepare(
          `INSERT INTO investor_profiles (
             id, contact_id, profile_name, entity_type, legal_name,
             address_line1, address_line2, city, state, postal_code, country,
             distribution_preference, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)`
        )
        .bind(
          profileId,
          contactId,
          parsed.data.profileName,
          parsed.data.entityType,
          parsed.data.legalName,
          parsed.data.addressLine1 ?? null,
          parsed.data.addressLine2 ?? null,
          parsed.data.city ?? null,
          parsed.data.state ?? null,
          parsed.data.postalCode ?? null,
          (parsed.data.country ?? "US").toUpperCase(),
          parsed.data.distributionPreference ?? "ach",
          nowIso
        )
        .run();

      return c.json(
        {
          ok: true,
          id: profileId,
          taxIdType: null,
          taxIdLast4: null,
          hasTaxId: false,
        },
        201
      );
    }
  );

  router.patch("/profiles/:id", enforceManifestPolicy("PATCH /api/crm/profiles/:id"), async (c) => {
    const principal = c.get("principal")!;
    const profileId = c.req.param("id");
    const rawBody = await c.req.json().catch(() => null);
    if (rawBody && typeof rawBody === "object" && ("taxId" in rawBody || "taxIdType" in rawBody)) {
      return c.json(
        {
          error:
            "TIN values cannot be modified via PATCH; use PUT /api/crm/profiles/:id/tax-id with sponsor_admin step-up",
        },
        400
      );
    }
    const parsed = updateProfileSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: "Invalid profile update payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const [existing, firm] = await Promise.all([
      db
        .prepare(
          `SELECT p.id, p.profile_name, c.email AS contact_email
           FROM investor_profiles p
           INNER JOIN contacts c ON c.id = p.contact_id
           WHERE p.id = ?1`
        )
        .bind(profileId)
        .first<{ id: string; profile_name: string; contact_email: string | null }>(),
      db
        .prepare("SELECT bank_cooling_off_hours FROM firm_settings WHERE id = 'default'")
        .first<{ bank_cooling_off_hours: number | null }>(),
    ]);
    if (!existing) {
      return c.json({ error: "Investor profile not found" }, 404);
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const sets: string[] = ["updated_at = ?1"];
    const binds: unknown[] = [nowIso];
    const addSet = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };

    const payoutRoutingFields: string[] = [];
    if (parsed.data.profileName !== undefined) addSet("profile_name", parsed.data.profileName);
    if (parsed.data.entityType !== undefined) addSet("entity_type", parsed.data.entityType);
    if (parsed.data.legalName !== undefined) addSet("legal_name", parsed.data.legalName);
    if (parsed.data.addressLine1 !== undefined) {
      addSet("address_line1", parsed.data.addressLine1);
      payoutRoutingFields.push("addressLine1");
    }
    if (parsed.data.addressLine2 !== undefined) {
      addSet("address_line2", parsed.data.addressLine2);
      payoutRoutingFields.push("addressLine2");
    }
    if (parsed.data.city !== undefined) {
      addSet("city", parsed.data.city);
      payoutRoutingFields.push("city");
    }
    if (parsed.data.state !== undefined) {
      addSet("state", parsed.data.state);
      payoutRoutingFields.push("state");
    }
    if (parsed.data.postalCode !== undefined) {
      addSet("postal_code", parsed.data.postalCode);
      payoutRoutingFields.push("postalCode");
    }
    if (parsed.data.country !== undefined) {
      addSet("country", parsed.data.country.toUpperCase());
      payoutRoutingFields.push("country");
    }
    if (parsed.data.distributionPreference !== undefined) {
      addSet("distribution_preference", parsed.data.distributionPreference);
      payoutRoutingFields.push("distributionPreference");
    }
    if (parsed.data.isActive !== undefined) addSet("is_active", parsed.data.isActive ? 1 : 0);

    let payoutCoolingOffUntil: string | null = null;
    if (payoutRoutingFields.length > 0) {
      const coolingHours = Math.max(24, firm?.bank_cooling_off_hours ?? DEFAULT_BANK_COOLING_OFF_HOURS);
      payoutCoolingOffUntil = new Date(nowMs + coolingHours * 3600 * 1000).toISOString();
      addSet("payout_address_cooling_off_until", payoutCoolingOffUntil);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.profile_updated",
      targetType: "investor_profile",
      targetId: profileId,
      metadata: {
        fields: Object.keys(parsed.data),
        ...(payoutCoolingOffUntil ? { payoutCoolingOffUntil } : {}),
      },
    });

    binds.push(profileId);
    await db
      .prepare(`UPDATE investor_profiles SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
      .bind(...binds)
      .run();

    // M7: Whenever CRM staff updates mailing address or distribution preference, send immediate fraud alerts to BOTH investor & all active sponsor_admins!
    if (payoutCoolingOffUntil) {
      await sendPayoutAddressChangeFraudAlerts(c.env, db, {
        profileName: parsed.data.profileName ?? existing.profile_name,
        investorEmail: existing.contact_email,
        actorEmail: principal.email,
        coolingOffUntil: payoutCoolingOffUntil,
        changedFields: payoutRoutingFields,
      });
    }

    return c.json({ ok: true, payoutCoolingOffUntil });
  });

  // Dedicated step-up sponsor_admin-only endpoint for setting or clearing encrypted TINs (M1).
  router.put(
    "/profiles/:id/tax-id",
    enforceManifestPolicy("PUT /api/crm/profiles/:id/tax-id"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");
      const parsed = putTaxIdSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid TIN payload; provide { taxId, taxIdType } or { taxId: null }" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare("SELECT id, contact_id FROM investor_profiles WHERE id = ?1")
        .bind(profileId)
        .first<{ id: string; contact_id: string }>();
      if (!existing) {
        return c.json({ error: "Investor profile not found" }, 404);
      }

      const nowIso = new Date().toISOString();
      if (parsed.data.taxId === null) {
        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "crm.profile_tax_id_cleared",
          targetType: "investor_profile",
          targetId: profileId,
          metadata: { contactId: existing.contact_id, stepUpMethod: principal.stepUpMethod },
        });
        await db
          .prepare(
            `UPDATE investor_profiles
             SET tax_id_enc = NULL, tax_id_key_version = NULL, tax_id_type = NULL, tax_id_last4 = NULL, updated_at = ?1
             WHERE id = ?2`
          )
          .bind(nowIso, profileId)
          .run();
        return c.json({ ok: true, taxIdType: null, taxIdLast4: null, hasTaxId: false });
      }

      const digits = normalizeTaxIdDigits(parsed.data.taxId);
      if (!digits) {
        return c.json({ error: "taxId must contain exactly 9 digits" }, 400);
      }
      const ring = await resolveUsableKeyRing(c.env);
      if (!ring) {
        return c.json({ error: "Encryption key unavailable" }, 503);
      }

      const enc = await encryptField(ring, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: profileId,
        plaintext: digits,
      });
      const last4 = digits.slice(-4);

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.profile_tax_id_updated",
        targetType: "investor_profile",
        targetId: profileId,
        metadata: {
          contactId: existing.contact_id,
          taxIdType: parsed.data.taxIdType,
          stepUpMethod: principal.stepUpMethod,
        },
      });

      await db
        .prepare(
          `UPDATE investor_profiles
           SET tax_id_enc = ?1, tax_id_key_version = ?2, tax_id_type = ?3, tax_id_last4 = ?4, updated_at = ?5
           WHERE id = ?6`
        )
        .bind(enc, ring.activeVersion, parsed.data.taxIdType, last4, nowIso, profileId)
        .run();

      return c.json({
        ok: true,
        taxIdType: parsed.data.taxIdType,
        taxIdLast4: last4,
        hasTaxId: true,
      });
    }
  );

  // Audited, rate-limited, step-up sponsor_admin-only full TIN reveal (Plan v5 §4 Commit 4, L9)
  router.post(
    "/profiles/:id/reveal-tax-id",
    enforceManifestPolicy("POST /api/crm/profiles/:id/reveal-tax-id"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");

      // Rate-limit TIN reveals per admin to prevent rapid bulk exfiltration via a hijacked step-up session (L9).
      const limiterStub = c.env.SECURITY_LIMITER.get(
        c.env.SECURITY_LIMITER.idFromName(`tin_reveal:${principal.userId}`)
      );
      const limitRes = await limiterStub.fetch("https://limiter/hit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ windowMs: 15 * 60_000, softLimit: 20, maxDelayMs: 60_000 }),
      });
      const limitData = (await limitRes.json()) as { allowed: boolean; retryAfterMs: number };
      if (!limitData.allowed) {
        c.header("Retry-After", String(Math.max(1, Math.ceil(limitData.retryAfterMs / 1000))));
        return c.json({ error: "TIN reveal rate limit exceeded; wait briefly before retrying" }, 429);
      }

      const ring = await resolveUsableKeyRing(c.env);
      if (!ring) {
        return c.json({ error: "Encryption key unavailable" }, 503);
      }

      const db = primaryDb(c.env.DB);
      const row = await db
        .prepare(
          "SELECT id, contact_id, legal_name, tax_id_enc, tax_id_type, tax_id_last4 FROM investor_profiles WHERE id = ?1"
        )
        .bind(profileId)
        .first<{
          id: string;
          contact_id: string;
          legal_name: string;
          tax_id_enc: string | null;
          tax_id_type: string | null;
          tax_id_last4: string | null;
        }>();

      if (!row) {
        return c.json({ error: "Investor profile not found" }, 404);
      }
      if (!row.tax_id_enc) {
        return c.json({ error: "No Tax ID is stored for this investor profile" }, 404);
      }

      const digits = await decryptField(ring, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: row.id,
        ciphertext: row.tax_id_enc,
      });

      // Audit BEFORE returning plaintext TIN; omit taxIdLast4 from immutable audit chain (Nit).
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.profile_tax_id_revealed",
        targetType: "investor_profile",
        targetId: row.id,
        metadata: {
          contactId: row.contact_id,
          taxIdType: row.tax_id_type,
          stepUpMethod: principal.stepUpMethod,
        },
      });

      c.header("Cache-Control", "no-store");
      return c.json({
        profileId: row.id,
        legalName: row.legal_name,
        taxIdType: row.tax_id_type,
        taxIdFormatted: formatTaxId(digits, row.tax_id_type),
        taxIdLast4: row.tax_id_last4,
      });
    }
  );

  // ─────────────────────────────── PROFILE SHARES ───────────────────────────────

  router.post(
    "/profiles/:id/shares",
    enforceManifestPolicy("POST /api/crm/profiles/:id/shares"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");
      const parsed = createShareSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid profile share payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [profile, targetUser] = await Promise.all([
        db.prepare("SELECT id FROM investor_profiles WHERE id = ?1").bind(profileId).first<{ id: string }>(),
        db
          .prepare("SELECT id, email FROM users WHERE id = ?1 AND is_active = 1")
          .bind(parsed.data.sharedWithUserId)
          .first<{ id: string; email: string }>(),
      ]);
      if (!profile) return c.json({ error: "Investor profile not found" }, 404);
      if (!targetUser) return c.json({ error: "Target user not found or inactive" }, 404);

      const existingActive = await db
        .prepare(
          "SELECT id FROM profile_shares WHERE profile_id = ?1 AND shared_with_user_id = ?2 AND revoked_at IS NULL"
        )
        .bind(profileId, parsed.data.sharedWithUserId)
        .first<{ id: string }>();

      const shareId = existingActive?.id ?? crypto.randomUUID();
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.profile_share_granted",
        targetType: "profile_share",
        targetId: shareId,
        metadata: {
          profileId,
          sharedWithUserId: parsed.data.sharedWithUserId,
          permission: parsed.data.permission,
        },
      });

      if (existingActive) {
        await db
          .prepare("UPDATE profile_shares SET permission = ?1, granted_by_user_id = ?2 WHERE id = ?3")
          .bind(parsed.data.permission, principal.userId, existingActive.id)
          .run();
      } else {
        await db
          .prepare(
            `INSERT INTO profile_shares (id, profile_id, shared_with_user_id, permission, granted_by_user_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(profile_id, shared_with_user_id) WHERE revoked_at IS NULL
             DO UPDATE SET permission = excluded.permission, granted_by_user_id = excluded.granted_by_user_id`
          )
          .bind(
            shareId,
            profileId,
            parsed.data.sharedWithUserId,
            parsed.data.permission,
            principal.userId,
            new Date().toISOString()
          )
          .run();
      }

      return c.json({ ok: true, id: shareId }, existingActive ? 200 : 201);
    }
  );

  router.delete(
    "/profiles/:id/shares/:shareId",
    enforceManifestPolicy("DELETE /api/crm/profiles/:id/shares/:shareId"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");
      const shareId = c.req.param("shareId");
      const db = primaryDb(c.env.DB);

      const existing = await db
        .prepare(
          "SELECT id, shared_with_user_id FROM profile_shares WHERE id = ?1 AND profile_id = ?2 AND revoked_at IS NULL"
        )
        .bind(shareId, profileId)
        .first<{ id: string; shared_with_user_id: string }>();
      if (!existing) {
        return c.json({ error: "Active profile share not found" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.profile_share_revoked",
        targetType: "profile_share",
        targetId: shareId,
        metadata: { profileId, sharedWithUserId: existing.shared_with_user_id },
      });

      await db
        .prepare("UPDATE profile_shares SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
        .bind(new Date().toISOString(), shareId)
        .run();

      return c.json({ ok: true });
    }
  );

  // ─────────────────────────────── ACCREDITATIONS ───────────────────────────────

  router.post(
    "/contacts/:id/accreditations",
    enforceManifestPolicy("POST /api/crm/contacts/:id/accreditations"),
    async (c) => {
      const principal = c.get("principal")!;
      const contactId = c.req.param("id");
      const parsed = createAccreditationSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid accreditation payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const contact = await db
        .prepare("SELECT id FROM contacts WHERE id = ?1")
        .bind(contactId)
        .first<{ id: string }>();
      if (!contact) return c.json({ error: "Contact not found" }, 404);

      if (parsed.data.profileId) {
        const prof = await db
          .prepare("SELECT id FROM investor_profiles WHERE id = ?1 AND contact_id = ?2")
          .bind(parsed.data.profileId, contactId)
          .first<{ id: string }>();
        if (!prof) {
          return c.json({ error: "Profile does not belong to this contact" }, 400);
        }
      }

      const accId = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.accreditation_recorded",
        targetType: "accreditation",
        targetId: accId,
        metadata: {
          contactId,
          ruleType: parsed.data.ruleType,
          status: parsed.data.status,
          expiresAt: parsed.data.expiresAt ?? null,
        },
      });

      await db
        .prepare(
          `INSERT INTO accreditations (
             id, contact_id, profile_id, rule_type, status, verifier_name,
             verified_at, expires_at, notes, created_by_user_id, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)`
        )
        .bind(
          accId,
          contactId,
          parsed.data.profileId ?? null,
          parsed.data.ruleType,
          parsed.data.status,
          parsed.data.verifierName ?? null,
          parsed.data.verifiedAt ?? (parsed.data.status === "verified" ? nowIso : null),
          parsed.data.expiresAt ?? null,
          parsed.data.notes ?? null,
          principal.userId,
          nowIso
        )
        .run();

      return c.json({ ok: true, id: accId }, 201);
    }
  );

  router.patch(
    "/accreditations/:id",
    enforceManifestPolicy("PATCH /api/crm/accreditations/:id"),
    async (c) => {
      const principal = c.get("principal")!;
      const accId = c.req.param("id");
      const parsed = updateAccreditationSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid accreditation update payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare("SELECT id, contact_id, status FROM accreditations WHERE id = ?1")
        .bind(accId)
        .first<{ id: string; contact_id: string; status: string }>();
      if (!existing) return c.json({ error: "Accreditation not found" }, 404);

      const nowIso = new Date().toISOString();
      const sets: string[] = ["updated_at = ?1"];
      const binds: unknown[] = [nowIso];
      const addSet = (col: string, val: unknown) => {
        binds.push(val);
        sets.push(`${col} = ?${binds.length}`);
      };

      if (parsed.data.ruleType !== undefined) addSet("rule_type", parsed.data.ruleType);
      if (parsed.data.status !== undefined) addSet("status", parsed.data.status);
      if (parsed.data.verifierName !== undefined) addSet("verifier_name", parsed.data.verifierName);
      if (parsed.data.verifiedAt !== undefined) addSet("verified_at", parsed.data.verifiedAt);
      if (parsed.data.expiresAt !== undefined) addSet("expires_at", parsed.data.expiresAt);
      if (parsed.data.notes !== undefined) addSet("notes", parsed.data.notes);

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.accreditation_updated",
        targetType: "accreditation",
        targetId: accId,
        metadata: {
          contactId: existing.contact_id,
          oldStatus: existing.status,
          newStatus: parsed.data.status ?? existing.status,
          fields: Object.keys(parsed.data),
        },
      });

      binds.push(accId);
      await db
        .prepare(`UPDATE accreditations SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
        .bind(...binds)
        .run();

      return c.json({ ok: true });
    }
  );

  // ─────────────────────────────── TAGS ───────────────────────────────

  router.get("/tags", enforceManifestPolicy("GET /api/crm/tags"), async (c) => {
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT t.id, t.name, t.color, t.created_at,
                (SELECT COUNT(*) FROM contact_tags ct WHERE ct.tag_id = t.id) AS contact_count
         FROM tags t ORDER BY t.name ASC`
      )
      .all();
    return c.json({ tags: results });
  });

  router.post("/tags", enforceManifestPolicy("POST /api/crm/tags"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createTagSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid tag payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const dup = await db
      .prepare("SELECT id FROM tags WHERE LOWER(name) = LOWER(?1)")
      .bind(parsed.data.name)
      .first<{ id: string }>();
    if (dup) {
      return c.json({ error: "Tag name already exists" }, 409);
    }

    const id = crypto.randomUUID();
    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.tag_created",
      targetType: "tag",
      targetId: id,
      metadata: { name: parsed.data.name },
    });

    await db
      .prepare("INSERT INTO tags (id, name, color, created_at) VALUES (?1, ?2, ?3, ?4)")
      .bind(id, parsed.data.name, parsed.data.color ?? "#10b981", new Date().toISOString())
      .run();

    return c.json({ ok: true, id }, 201);
  });

  router.delete("/tags/:id", enforceManifestPolicy("DELETE /api/crm/tags/:id"), async (c) => {
    const principal = c.get("principal")!;
    const id = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const existing = await db.prepare("SELECT id, name FROM tags WHERE id = ?1").bind(id).first<{ id: string; name: string }>();
    if (!existing) {
      return c.json({ error: "Tag not found" }, 404);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.tag_deleted",
      targetType: "tag",
      targetId: id,
      metadata: { name: existing.name },
    });

    await db.prepare("DELETE FROM tags WHERE id = ?1").bind(id).run();
    return c.json({ ok: true });
  });

  // ─────────────────────────────── PIPELINES & KANBAN ───────────────────────────────

  router.get("/pipelines", enforceManifestPolicy("GET /api/crm/pipelines"), async (c) => {
    const db = primaryDb(c.env.DB);
    const [pipesRes, stagesRes, entriesRes] = await Promise.all([
      db.prepare("SELECT * FROM pipelines ORDER BY is_default DESC, name ASC").all<{
        id: string;
        name: string;
        description: string | null;
        is_default: number;
      }>(),
      db.prepare("SELECT * FROM pipeline_stages ORDER BY position ASC").all<{
        id: string;
        pipeline_id: string;
        name: string;
        position: number;
        color: string;
      }>(),
      db
        .prepare(
          `SELECT
             pe.*, c.full_name AS contact_name, c.email AS contact_email, c.company AS contact_company,
             c.status AS contact_status, o.name AS offering_name
           FROM pipeline_entries pe
           INNER JOIN contacts c ON c.id = pe.contact_id
           LEFT JOIN offerings o ON o.id = pe.offering_id
           ORDER BY pe.position ASC, pe.updated_at DESC`
        )
        .all<{
          id: string;
          pipeline_id: string;
          stage_id: string;
          [key: string]: unknown;
        }>(),
    ]);

    const pipelines = pipesRes.results.map((p) => {
      const stages = stagesRes.results
        .filter((s) => s.pipeline_id === p.id)
        .map((s) => ({
          ...s,
          entries: entriesRes.results.filter((e) => e.stage_id === s.id),
        }));
      return { ...p, stages };
    });

    return c.json({ pipelines });
  });

  router.post("/pipelines", enforceManifestPolicy("POST /api/crm/pipelines"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createPipelineSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid pipeline payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const dup = await db
      .prepare("SELECT id FROM pipelines WHERE LOWER(name) = LOWER(?1)")
      .bind(parsed.data.name)
      .first<{ id: string }>();
    if (dup) return c.json({ error: "Pipeline name already exists" }, 409);

    const pipelineId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.pipeline_created",
      targetType: "pipeline",
      targetId: pipelineId,
      metadata: { stageCount: parsed.data.stages.length },
    });

    const statements: D1PreparedStatement[] = [
      db
        .prepare(
          "INSERT INTO pipelines (id, name, description, is_default, created_at, updated_at) VALUES (?1, ?2, ?3, 0, ?4, ?4)"
        )
        .bind(pipelineId, parsed.data.name, parsed.data.description ?? null, nowIso),
    ];

    parsed.data.stages.forEach((st, idx) => {
      statements.push(
        db
          .prepare(
            "INSERT INTO pipeline_stages (id, pipeline_id, name, position, color) VALUES (?1, ?2, ?3, ?4, ?5)"
          )
          .bind(crypto.randomUUID(), pipelineId, st.name, idx + 1, st.color ?? "#3b82f6")
      );
    });

    await db.batch(statements);
    return c.json({ ok: true, id: pipelineId }, 201);
  });

  router.post(
    "/pipelines/:id/entries",
    enforceManifestPolicy("POST /api/crm/pipelines/:id/entries"),
    async (c) => {
      const principal = c.get("principal")!;
      const pipelineId = c.req.param("id");
      const parsed = createPipelineEntrySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid pipeline entry payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [stage, contact] = await Promise.all([
        db
          .prepare("SELECT id, name FROM pipeline_stages WHERE id = ?1 AND pipeline_id = ?2")
          .bind(parsed.data.stageId, pipelineId)
          .first<{ id: string; name: string }>(),
        db
          .prepare("SELECT id FROM contacts WHERE id = ?1")
          .bind(parsed.data.contactId)
          .first<{ id: string }>(),
      ]);
      if (!stage) return c.json({ error: "Stage not found in this pipeline" }, 404);
      if (!contact) return c.json({ error: "Contact not found" }, 404);
      if (parsed.data.offeringId && !(await verifyOfferingExists(db, parsed.data.offeringId))) {
        return c.json({ error: "Specified offeringId does not exist" }, 400);
      }
      if (parsed.data.ownerUserId && !(await verifyUserExists(db, parsed.data.ownerUserId))) {
        return c.json({ error: "Specified ownerUserId does not exist" }, 400);
      }

      const entryId = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.pipeline_entry_created",
        targetType: "pipeline_entry",
        targetId: entryId,
        metadata: {
          pipelineId,
          stageId: parsed.data.stageId,
          contactId: parsed.data.contactId,
          targetCommitmentCents: parsed.data.targetCommitmentCents ?? null,
        },
      });

      await db.batch([
        db
          .prepare(
            `INSERT INTO pipeline_entries (
               id, pipeline_id, stage_id, contact_id, offering_id, target_commitment_cents,
               owner_user_id, position, notes, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?9)`
          )
          .bind(
            entryId,
            pipelineId,
            parsed.data.stageId,
            parsed.data.contactId,
            parsed.data.offeringId ?? null,
            parsed.data.targetCommitmentCents ?? null,
            parsed.data.ownerUserId ?? principal.userId,
            parsed.data.notes ?? null,
            nowIso
          ),
        db
          .prepare(
            `INSERT INTO activities (id, contact_id, offering_id, activity_type, subject, body, occurred_at, created_by_user_id, created_at)
             VALUES (?1, ?2, ?3, 'stage_change', ?4, ?5, ?6, ?7, ?6)`
          )
          .bind(
            crypto.randomUUID(),
            parsed.data.contactId,
            parsed.data.offeringId ?? null,
            `Added to pipeline stage: ${stage.name}`,
            parsed.data.notes ?? null,
            nowIso,
            principal.userId
          ),
      ]);

      return c.json({ ok: true, id: entryId }, 201);
    }
  );

  router.patch(
    "/pipeline-entries/:id",
    enforceManifestPolicy("PATCH /api/crm/pipeline-entries/:id"),
    async (c) => {
      const principal = c.get("principal")!;
      const entryId = c.req.param("id");
      const parsed = updatePipelineEntrySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid pipeline entry update" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare("SELECT id, pipeline_id, stage_id, contact_id, offering_id FROM pipeline_entries WHERE id = ?1")
        .bind(entryId)
        .first<{
          id: string;
          pipeline_id: string;
          stage_id: string;
          contact_id: string;
          offering_id: string | null;
        }>();
      if (!existing) return c.json({ error: "Pipeline entry not found" }, 404);

      if (parsed.data.offeringId && !(await verifyOfferingExists(db, parsed.data.offeringId))) {
        return c.json({ error: "Specified offeringId does not exist" }, 400);
      }
      if (parsed.data.ownerUserId && !(await verifyUserExists(db, parsed.data.ownerUserId))) {
        return c.json({ error: "Specified ownerUserId does not exist" }, 400);
      }

      let newStageName: string | null = null;
      if (parsed.data.stageId && parsed.data.stageId !== existing.stage_id) {
        const targetStage = await db
          .prepare("SELECT id, name FROM pipeline_stages WHERE id = ?1 AND pipeline_id = ?2")
          .bind(parsed.data.stageId, existing.pipeline_id)
          .first<{ id: string; name: string }>();
        if (!targetStage) {
          return c.json({ error: "Target stage does not belong to this pipeline" }, 400);
        }
        newStageName = targetStage.name;
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.pipeline_entry_updated",
        targetType: "pipeline_entry",
        targetId: entryId,
        metadata: {
          oldStageId: existing.stage_id,
          newStageId: parsed.data.stageId ?? existing.stage_id,
          fields: Object.keys(parsed.data),
        },
      });

      const nowIso = new Date().toISOString();
      const sets: string[] = ["updated_at = ?1"];
      const binds: unknown[] = [nowIso];
      const addSet = (col: string, val: unknown) => {
        binds.push(val);
        sets.push(`${col} = ?${binds.length}`);
      };

      if (parsed.data.stageId !== undefined) addSet("stage_id", parsed.data.stageId);
      if (parsed.data.offeringId !== undefined) addSet("offering_id", parsed.data.offeringId);
      if (parsed.data.targetCommitmentCents !== undefined) {
        addSet("target_commitment_cents", parsed.data.targetCommitmentCents);
      }
      if (parsed.data.ownerUserId !== undefined) addSet("owner_user_id", parsed.data.ownerUserId);
      if (parsed.data.position !== undefined) addSet("position", parsed.data.position);
      if (parsed.data.notes !== undefined) addSet("notes", parsed.data.notes);

      binds.push(entryId);
      const statements: D1PreparedStatement[] = [
        db
          .prepare(`UPDATE pipeline_entries SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
          .bind(...binds),
      ];

      if (newStageName) {
        statements.push(
          db
            .prepare(
              `INSERT INTO activities (id, contact_id, offering_id, activity_type, subject, body, occurred_at, created_by_user_id, created_at)
               VALUES (?1, ?2, ?3, 'stage_change', ?4, NULL, ?5, ?6, ?5)`
            )
            .bind(
              crypto.randomUUID(),
              existing.contact_id,
              parsed.data.offeringId !== undefined ? parsed.data.offeringId : existing.offering_id,
              `Moved pipeline stage to: ${newStageName}`,
              nowIso,
              principal.userId
            )
        );
      }

      await db.batch(statements);
      return c.json({ ok: true });
    }
  );

  router.delete(
    "/pipeline-entries/:id",
    enforceManifestPolicy("DELETE /api/crm/pipeline-entries/:id"),
    async (c) => {
      const principal = c.get("principal")!;
      const entryId = c.req.param("id");
      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare("SELECT id, contact_id FROM pipeline_entries WHERE id = ?1")
        .bind(entryId)
        .first<{ id: string; contact_id: string }>();
      if (!existing) {
        return c.json({ error: "Pipeline entry not found" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.pipeline_entry_deleted",
        targetType: "pipeline_entry",
        targetId: entryId,
        metadata: { contactId: existing.contact_id },
      });

      await db.prepare("DELETE FROM pipeline_entries WHERE id = ?1").bind(entryId).run();
      return c.json({ ok: true });
    }
  );

  // ─────────────────────────────── TASKS ───────────────────────────────

  router.get("/tasks", enforceManifestPolicy("GET /api/crm/tasks"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const where: string[] = [];
    const params: unknown[] = [];
    const bind = (val: unknown) => {
      params.push(val);
      return `?${params.length}`;
    };

    const status = url.searchParams.get("status")?.trim();
    if (status && (TASK_STATUSES as readonly string[]).includes(status)) {
      where.push(`t.status = ${bind(status)}`);
    }
    const contactId = url.searchParams.get("contactId")?.trim();
    if (contactId) {
      where.push(`t.contact_id = ${bind(contactId)}`);
    }
    const assignedTo = url.searchParams.get("assignedToUserId")?.trim();
    if (assignedTo) {
      where.push(`t.assigned_to_user_id = ${bind(assignedTo)}`);
    }
    if (url.searchParams.get("overdue") === "true") {
      where.push(
        `t.status IN ('open', 'in_progress') AND t.due_at IS NOT NULL AND t.due_at < ${bind(new Date().toISOString())}`
      );
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const { results } = await db
      .prepare(
        `SELECT
           t.*, c.full_name AS contact_name, u.full_name AS assigned_to_name, o.name AS offering_name
         FROM tasks t
         LEFT JOIN contacts c ON c.id = t.contact_id
         LEFT JOIN users u ON u.id = t.assigned_to_user_id
         LEFT JOIN offerings o ON o.id = t.offering_id
         ${whereClause}
         ORDER BY CASE WHEN t.due_at IS NULL THEN 1 ELSE 0 END, t.due_at ASC, t.created_at DESC
         LIMIT 200`
      )
      .bind(...params)
      .all();

    return c.json({ tasks: results });
  });

  router.post("/tasks", enforceManifestPolicy("POST /api/crm/tasks"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createTaskSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid task payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    if (parsed.data.contactId) {
      const contact = await db
        .prepare("SELECT id FROM contacts WHERE id = ?1")
        .bind(parsed.data.contactId)
        .first<{ id: string }>();
      if (!contact) return c.json({ error: "Contact not found" }, 404);
    }
    if (parsed.data.offeringId && !(await verifyOfferingExists(db, parsed.data.offeringId))) {
      return c.json({ error: "Specified offeringId does not exist" }, 400);
    }
    if (
      parsed.data.assignedToUserId &&
      !(await verifyUserExists(db, parsed.data.assignedToUserId))
    ) {
      return c.json({ error: "Specified assignedToUserId does not exist" }, 400);
    }

    const taskId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.task_created",
      targetType: "task",
      targetId: taskId,
      metadata: { contactId: parsed.data.contactId ?? null, priority: parsed.data.priority ?? "normal" },
    });

    await db
      .prepare(
        `INSERT INTO tasks (
           id, contact_id, offering_id, title, description, status, priority, due_at,
           assigned_to_user_id, created_by_user_id, completed_at, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)`
      )
      .bind(
        taskId,
        parsed.data.contactId ?? null,
        parsed.data.offeringId ?? null,
        parsed.data.title,
        parsed.data.description ?? null,
        parsed.data.status ?? "open",
        parsed.data.priority ?? "normal",
        parsed.data.dueAt ?? null,
        parsed.data.assignedToUserId ?? principal.userId,
        principal.userId,
        parsed.data.status === "completed" ? nowIso : null,
        nowIso
      )
      .run();

    return c.json({ ok: true, id: taskId }, 201);
  });

  router.patch("/tasks/:id", enforceManifestPolicy("PATCH /api/crm/tasks/:id"), async (c) => {
    const principal = c.get("principal")!;
    const taskId = c.req.param("id");
    const parsed = updateTaskSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid task update payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare("SELECT id, status FROM tasks WHERE id = ?1")
      .bind(taskId)
      .first<{ id: string; status: string }>();
    if (!existing) return c.json({ error: "Task not found" }, 404);

    if (parsed.data.offeringId && !(await verifyOfferingExists(db, parsed.data.offeringId))) {
      return c.json({ error: "Specified offeringId does not exist" }, 400);
    }
    if (
      parsed.data.assignedToUserId &&
      !(await verifyUserExists(db, parsed.data.assignedToUserId))
    ) {
      return c.json({ error: "Specified assignedToUserId does not exist" }, 400);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "crm.task_updated",
      targetType: "task",
      targetId: taskId,
      metadata: {
        oldStatus: existing.status,
        newStatus: parsed.data.status ?? existing.status,
        fields: Object.keys(parsed.data),
      },
    });

    const nowIso = new Date().toISOString();
    const sets: string[] = ["updated_at = ?1"];
    const binds: unknown[] = [nowIso];
    const addSet = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };

    if (parsed.data.title !== undefined) addSet("title", parsed.data.title);
    if (parsed.data.description !== undefined) addSet("description", parsed.data.description);
    if (parsed.data.priority !== undefined) addSet("priority", parsed.data.priority);
    if (parsed.data.dueAt !== undefined) addSet("due_at", parsed.data.dueAt);
    if (parsed.data.offeringId !== undefined) addSet("offering_id", parsed.data.offeringId);
    if (parsed.data.assignedToUserId !== undefined) {
      addSet("assigned_to_user_id", parsed.data.assignedToUserId);
    }
    if (parsed.data.status !== undefined) {
      addSet("status", parsed.data.status);
      addSet("completed_at", parsed.data.status === "completed" ? nowIso : null);
    }

    binds.push(taskId);
    await db
      .prepare(`UPDATE tasks SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
      .bind(...binds)
      .run();

    return c.json({ ok: true });
  });

  // ─────────────────────────────── ACTIVITIES ───────────────────────────────

  router.get(
    "/contacts/:id/activities",
    enforceManifestPolicy("GET /api/crm/contacts/:id/activities"),
    async (c) => {
      const contactId = c.req.param("id");
      const db = primaryDb(c.env.DB);
      const { results } = await db
        .prepare(
          `SELECT a.*, u.full_name AS created_by_name
           FROM activities a
           LEFT JOIN users u ON u.id = a.created_by_user_id
           WHERE a.contact_id = ?1
           ORDER BY a.occurred_at DESC LIMIT 200`
        )
        .bind(contactId)
        .all();
      return c.json({ activities: results });
    }
  );

  router.post(
    "/contacts/:id/activities",
    enforceManifestPolicy("POST /api/crm/contacts/:id/activities"),
    async (c) => {
      const principal = c.get("principal")!;
      const contactId = c.req.param("id");
      const parsed = createActivitySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid activity payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const contact = await db
        .prepare("SELECT id FROM contacts WHERE id = ?1")
        .bind(contactId)
        .first<{ id: string }>();
      if (!contact) return c.json({ error: "Contact not found" }, 404);
      if (parsed.data.offeringId && !(await verifyOfferingExists(db, parsed.data.offeringId))) {
        return c.json({ error: "Specified offeringId does not exist" }, 400);
      }

      const activityId = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "crm.activity_logged",
        targetType: "activity",
        targetId: activityId,
        metadata: { contactId, activityType: parsed.data.activityType },
      });

      await db
        .prepare(
          `INSERT INTO activities (id, contact_id, offering_id, activity_type, subject, body, occurred_at, created_by_user_id, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
        )
        .bind(
          activityId,
          contactId,
          parsed.data.offeringId ?? null,
          parsed.data.activityType,
          parsed.data.subject,
          parsed.data.body ?? null,
          parsed.data.occurredAt ?? nowIso,
          principal.userId,
          nowIso
        )
        .run();

      return c.json({ ok: true, id: activityId }, 201);
    }
  );

  return router;
}
