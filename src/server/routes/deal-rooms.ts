import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import type { RateLimitCheckResponse } from "@server/durable-objects/security-limiter";
import { appendAuditLog } from "@server/security/audit-client";
import { isValidCalendarDate } from "@server/security/csv";
import {
  ALLOWED_GALLERY_IMAGE_TYPES,
  canPrincipalAccessDealRoom,
  resolveDealRoomKeyRing,
  streamDecryptedGalleryImage,
  type GalleryDocRow,
} from "@server/security/deal-room-access";
import { sanitizeUpdateHtml } from "@server/security/html-sanitize";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { getProfileAccessForPrincipal } from "@server/security/scopes";
import { isInternalSponsorRole } from "@server/security/sessions";
import { resolveTurnstileConfig, verifyTurnstileToken } from "@server/security/turnstile";
import { scheduleSignedWebhooks } from "@server/security/webhooks";

const upsertDealRoomSchema = z.object({
  visibility: z.enum(["private_506b", "public_506c"]),
  isPublished: z.boolean().default(false),
  headline: z.string().trim().min(3).max(200),
  summaryHtml: z.string().max(100_000).default(""),
  targetIrrBps: z.number().int().min(0).max(100_000).nullable().optional(),
  targetEquityMultipleBps: z.number().int().min(10_000).max(500_000).nullable().optional(),
  holdPeriodMonths: z.number().int().min(1).max(600).nullable().optional(),
  minimumInvestmentCents: z.number().int().min(100).max(100_000_000_000).nullable().optional(),
  fundingDeadline: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(isValidCalendarDate, "Invalid calendar date")
    .nullable()
    .optional(),
  allowSoftCommitments: z.boolean().default(true),
  waitlistEnabled: z.boolean().default(true),
  surveyQuestion: z.string().trim().max(300).nullable().optional(),
});

const createTabSchema = z.object({
  title: z.string().trim().min(1).max(80),
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9][a-z0-9-]{0,60}$/, "Slug must be lowercase alphanumeric and hyphens"),
  bodyHtml: z.string().max(100_000).default(""),
  sortOrder: z.number().int().min(0).max(1000).default(0),
});

const updateTabSchema = z.object({
  title: z.string().trim().min(1).max(80).optional(),
  bodyHtml: z.string().max(100_000).optional(),
  sortOrder: z.number().int().min(0).max(1000).optional(),
});

const attachGallerySchema = z.object({
  documentId: z.string().uuid(),
  caption: z.string().trim().max(300).nullable().optional(),
  sortOrder: z.number().int().min(0).max(1000).default(0),
});

const attachDealRoomDocumentSchema = z.object({
  documentId: z.string().uuid(),
  sortOrder: z.number().int().min(0).max(1000).default(0),
});

const grantAccessSchema = z
  .object({
    contactId: z.string().uuid().optional(),
    tagId: z.string().uuid().optional(),
  })
  .refine(
    (v) => (v.contactId !== undefined) !== (v.tagId !== undefined),
    "Provide exactly one of contactId or tagId"
  );

const reviewSoftCommitmentSchema = z.object({
  status: z.enum(["submitted", "waitlisted", "approved", "declined"]),
  notes: z.string().trim().max(1000).nullable().optional(),
});

const publicInterestSchema = z.object({
  name: z.string().trim().min(2).max(150),
  email: z.string().trim().email().max(254),
  amountCents: z.number().int().min(100).max(100_000_000_000),
  accreditedAttestation: z.literal(true),
  notes: z.string().trim().max(1000).nullable().optional(),
  turnstileToken: z.string().max(4096).optional(),
});

const portalSoftCommitmentSchema = z.object({
  profileId: z.string().uuid().nullable().optional(),
  amountCents: z.number().int().min(100).max(100_000_000_000),
  accreditedAttestation: z.literal(true),
  notes: z.string().trim().max(1000).nullable().optional(),
});

const recordViewSchema = z.object({
  tabSlug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9][a-z0-9-]{0,60}$/)
    .default("overview"),
  durationSeconds: z.number().int().min(0).max(3_600).default(0),
});

const surveyResponseSchema = z.object({
  interestLevel: z.enum(["high", "medium", "low", "pass"]),
  feedback: z.string().trim().max(1000).nullable().optional(),
});

async function hitRateLimiter(
  env: Env,
  key: string,
  windowMs: number,
  softLimit: number
): Promise<RateLimitCheckResponse> {
  const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(key));
  const res = await stub.fetch("https://limiter/hit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ windowMs, softLimit, maxDelayMs: 60_000 }),
  });
  return (await res.json()) as RateLimitCheckResponse;
}

// ─────────────────────────────── SPONSOR DEAL ROOM ROUTES (/api/deal-rooms) ───────────────────────────────

export function createSponsorDealRoomRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // List all offerings with their deal room configuration and high-level counts
  router.get("/", enforceManifestPolicy("GET /api/deal-rooms"), async (c) => {
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT
           o.id AS offering_id, o.name AS offering_name, o.slug, o.asset_type, o.location,
           o.status AS offering_status, o.offering_rule, o.target_raise_cents,
           dr.visibility, dr.is_published, dr.headline, dr.target_irr_bps,
           dr.target_equity_multiple_bps, dr.hold_period_months, dr.minimum_investment_cents,
           dr.funding_deadline, dr.allow_soft_commitments, dr.waitlist_enabled,
           dr.survey_question, dr.published_at, dr.updated_at,
           CASE WHEN dr.offering_id IS NOT NULL THEN 1 ELSE 0 END AS configured,
           (SELECT COUNT(*) FROM soft_commitments sc
            WHERE sc.offering_id = o.id AND sc.status IN ('submitted', 'waitlisted', 'approved')) AS active_commitment_count,
           (SELECT COALESCE(SUM(sc.amount_cents), 0) FROM soft_commitments sc
            WHERE sc.offering_id = o.id AND sc.status IN ('submitted', 'waitlisted', 'approved')) AS active_commitment_cents,
           (SELECT COUNT(*) FROM offering_views ov WHERE ov.offering_id = o.id) AS total_views
         FROM offerings o
         LEFT JOIN deal_rooms dr ON dr.offering_id = o.id
         ORDER BY o.created_at DESC LIMIT 200`
      )
      .all();

    return c.json({ dealRooms: results });
  });

  // Get full deal room detail for sponsor builder (tabs, gallery, access rules, non-tax offering docs)
  router.get("/:offeringId", enforceManifestPolicy("GET /api/deal-rooms/:offeringId"), async (c) => {
    const db = primaryDb(c.env.DB);
    const offeringId = c.req.param("offeringId");

    const offering = await db
      .prepare(
        `SELECT id, name, slug, entity_name, asset_type, location, status, offering_rule,
                target_raise_cents, minimum_investment_cents
         FROM offerings WHERE id = ?1`
      )
      .bind(offeringId)
      .first<Record<string, unknown>>();
    if (!offering) return c.json({ error: "Offering not found" }, 404);

    const [room, tabsRes, galleryRes, attachedDocsRes, accessRes, docsRes] = await Promise.all([
      db.prepare("SELECT * FROM deal_rooms WHERE offering_id = ?1").bind(offeringId).first(),
      db
        .prepare(
          `SELECT id, offering_id, title, slug, body_html, sort_order, created_at, updated_at
           FROM deal_room_tabs WHERE offering_id = ?1 ORDER BY sort_order ASC, created_at ASC`
        )
        .bind(offeringId)
        .all(),
      db
        .prepare(
          `SELECT g.id, g.offering_id, g.document_id, g.caption, g.sort_order, g.created_at,
                  d.title AS document_title, d.filename, d.content_type
           FROM deal_room_gallery g
           INNER JOIN documents d ON d.id = g.document_id
           WHERE g.offering_id = ?1 AND d.soft_deleted_at IS NULL
           ORDER BY g.sort_order ASC, g.created_at ASC`
        )
        .bind(offeringId)
        .all(),
      db
        .prepare(
          `SELECT drd.id, drd.offering_id, drd.document_id, drd.sort_order, drd.created_at,
                  d.category, d.title, d.filename, d.content_type, d.plaintext_size_bytes
           FROM deal_room_documents drd
           INNER JOIN documents d ON d.id = drd.document_id
           WHERE drd.offering_id = ?1 AND d.soft_deleted_at IS NULL
           ORDER BY drd.sort_order ASC, drd.created_at ASC`
        )
        .bind(offeringId)
        .all(),
      db
        .prepare(
          `SELECT a.id, a.offering_id, a.contact_id, a.tag_id, a.created_at,
                  ct.full_name AS contact_name, ct.email AS contact_email,
                  t.name AS tag_name, t.color AS tag_color
           FROM deal_room_access a
           LEFT JOIN contacts ct ON ct.id = a.contact_id
           LEFT JOIN tags t ON t.id = a.tag_id
           WHERE a.offering_id = ?1
           ORDER BY a.created_at DESC`
        )
        .bind(offeringId)
        .all(),
      db
        .prepare(
          `SELECT id, category, title, filename, content_type, plaintext_size_bytes, created_at
           FROM documents
           WHERE offering_id = ?1
             AND profile_id IS NULL
             AND soft_deleted_at IS NULL
             AND category NOT IN ('tax_k1', 'tax_other')
           ORDER BY created_at DESC LIMIT 100`
        )
        .bind(offeringId)
        .all(),
    ]);

    return c.json({
      offering,
      dealRoom: room ?? null,
      tabs: tabsRes.results,
      gallery: galleryRes.results,
      dealRoomDocuments: attachedDocsRes.results,
      accessGrants: accessRes.results,
      offeringDocuments: docsRes.results,
    });
  });

  // Upsert deal room configuration (sponsor_admin; atomically enforces 506(b) offerings CANNOT be set public_506c!)
  router.put("/:offeringId", enforceManifestPolicy("PUT /api/deal-rooms/:offeringId"), async (c) => {
    const principal = c.get("principal")!;
    const offeringId = c.req.param("offeringId");
    const parsed = upsertDealRoomSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid deal room payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const offering = await db
      .prepare("SELECT id, offering_rule, minimum_investment_cents FROM offerings WHERE id = ?1")
      .bind(offeringId)
      .first<{ id: string; offering_rule: string; minimum_investment_cents: number | null }>();
    if (!offering) return c.json({ error: "Offering not found" }, 404);

    // SEC Reg D safeguard: a Rule 506(b) offering MUST NEVER be configured as public_506c!
    if (parsed.data.visibility === "public_506c" && offering.offering_rule !== "506c") {
      return c.json(
        {
          error:
            "Rule 506(b) offerings cannot use public_506c visibility; update the offering rule to 506c first if general solicitation is permitted",
          code: "REG_D_VISIBILITY_MISMATCH",
        },
        400
      );
    }

    const existing = await db
      .prepare("SELECT offering_id, published_at FROM deal_rooms WHERE offering_id = ?1")
      .bind(offeringId)
      .first<{ offering_id: string; published_at: string | null }>();

    const cleanSummaryHtml = sanitizeUpdateHtml(parsed.data.summaryHtml);
    const nowIso = new Date().toISOString();
    const publishedAt = parsed.data.isPublished ? (existing?.published_at ?? nowIso) : null;
    const minInvestCents =
      parsed.data.minimumInvestmentCents !== undefined
        ? parsed.data.minimumInvestmentCents
        : offering.minimum_investment_cents;

    // Conditional INSERT...SELECT enforces offering_rule atomically inside SQLite so a concurrent downgrade
    // to 506(b) can NEVER leave a public_506c row on a 506(b) offering!
    const upsertRes = await db
      .prepare(
        `INSERT INTO deal_rooms (
           offering_id, visibility, is_published, headline, summary_html,
           target_irr_bps, target_equity_multiple_bps, hold_period_months,
           minimum_investment_cents, funding_deadline, allow_soft_commitments,
           waitlist_enabled, survey_question, published_at, created_by_user_id,
           created_at, updated_at
         )
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16
         WHERE EXISTS (
           SELECT 1 FROM offerings o
           WHERE o.id = ?1 AND (?2 = 'private_506b' OR o.offering_rule = '506c')
         )
         ON CONFLICT(offering_id) DO UPDATE SET
           visibility = excluded.visibility,
           is_published = excluded.is_published,
           headline = excluded.headline,
           summary_html = excluded.summary_html,
           target_irr_bps = excluded.target_irr_bps,
           target_equity_multiple_bps = excluded.target_equity_multiple_bps,
           hold_period_months = excluded.hold_period_months,
           minimum_investment_cents = excluded.minimum_investment_cents,
           funding_deadline = excluded.funding_deadline,
           allow_soft_commitments = excluded.allow_soft_commitments,
           waitlist_enabled = excluded.waitlist_enabled,
           survey_question = excluded.survey_question,
           published_at = excluded.published_at,
           updated_at = excluded.updated_at`
      )
      .bind(
        offeringId,
        parsed.data.visibility,
        parsed.data.isPublished ? 1 : 0,
        parsed.data.headline,
        cleanSummaryHtml,
        parsed.data.targetIrrBps ?? null,
        parsed.data.targetEquityMultipleBps ?? null,
        parsed.data.holdPeriodMonths ?? null,
        minInvestCents ?? null,
        parsed.data.fundingDeadline ?? null,
        parsed.data.allowSoftCommitments ? 1 : 0,
        parsed.data.waitlistEnabled ? 1 : 0,
        parsed.data.surveyQuestion ?? null,
        publishedAt,
        principal.userId,
        nowIso
      )
      .run();

    if ((upsertRes.meta?.changes ?? 0) !== 1) {
      return c.json(
        {
          error:
            "Offering rule changed concurrently; Rule 506(b) offerings cannot use public_506c visibility",
          code: "REG_D_VISIBILITY_MISMATCH",
        },
        400
      );
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "deal_room.upserted",
      targetType: "deal_room",
      targetId: offeringId,
      metadata: {
        visibility: parsed.data.visibility,
        isPublished: parsed.data.isPublished,
      },
    });

    return c.json({ ok: true, offeringId, visibility: parsed.data.visibility, isPublished: parsed.data.isPublished });
  });

  // Custom Tabs CRUD
  router.post(
    "/:offeringId/tabs",
    enforceManifestPolicy("POST /api/deal-rooms/:offeringId/tabs"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const parsed = createTabSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid tab payload", details: parsed.error.flatten() }, 400);
      }

      const db = primaryDb(c.env.DB);
      const room = await db
        .prepare("SELECT offering_id FROM deal_rooms WHERE offering_id = ?1")
        .bind(offeringId)
        .first<{ offering_id: string }>();
      if (!room) return c.json({ error: "Deal room not configured for this offering" }, 404);

      const tabId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      const cleanBodyHtml = sanitizeUpdateHtml(parsed.data.bodyHtml);
      try {
        await db
          .prepare(
            `INSERT INTO deal_room_tabs (id, offering_id, title, slug, body_html, sort_order, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)`
          )
          .bind(tabId, offeringId, parsed.data.title, parsed.data.slug, cleanBodyHtml, parsed.data.sortOrder, nowIso)
          .run();
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "A tab with this slug already exists in this deal room" }, 409);
        }
        throw err;
      }

      return c.json({ ok: true, id: tabId, slug: parsed.data.slug }, 201);
    }
  );

  router.patch(
    "/:offeringId/tabs/:tabId",
    enforceManifestPolicy("PATCH /api/deal-rooms/:offeringId/tabs/:tabId"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const tabId = c.req.param("tabId");
      const parsed = updateTabSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success || Object.keys(parsed.data).length === 0) {
        return c.json({ error: "Invalid tab update payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();
      const sets: string[] = ["updated_at = ?1"];
      const binds: unknown[] = [nowIso];
      const add = (col: string, val: unknown) => {
        binds.push(val);
        sets.push(`${col} = ?${binds.length}`);
      };
      if (parsed.data.title !== undefined) add("title", parsed.data.title);
      if (parsed.data.bodyHtml !== undefined) add("body_html", sanitizeUpdateHtml(parsed.data.bodyHtml));
      if (parsed.data.sortOrder !== undefined) add("sort_order", parsed.data.sortOrder);

      binds.push(tabId, offeringId);
      const res = await db
        .prepare(
          `UPDATE deal_room_tabs SET ${sets.join(", ")} WHERE id = ?${binds.length - 1} AND offering_id = ?${binds.length}`
        )
        .bind(...binds)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) return c.json({ error: "Tab not found" }, 404);
      return c.json({ ok: true });
    }
  );

  router.delete(
    "/:offeringId/tabs/:tabId",
    enforceManifestPolicy("DELETE /api/deal-rooms/:offeringId/tabs/:tabId"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const tabId = c.req.param("tabId");
      const db = primaryDb(c.env.DB);
      const res = await db
        .prepare("DELETE FROM deal_room_tabs WHERE id = ?1 AND offering_id = ?2")
        .bind(tabId, offeringId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) return c.json({ error: "Tab not found" }, 404);
      return c.json({ ok: true });
    }
  );

  // Asset Gallery Management (strictly raster PNG/JPEG offering-scoped encrypted documents!)
  router.post(
    "/:offeringId/gallery",
    enforceManifestPolicy("POST /api/deal-rooms/:offeringId/gallery"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const parsed = attachGallerySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid gallery payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [room, doc] = await Promise.all([
        db
          .prepare("SELECT offering_id FROM deal_rooms WHERE offering_id = ?1")
          .bind(offeringId)
          .first<{ offering_id: string }>(),
        db
          .prepare(
            `SELECT id, offering_id, profile_id, category, content_type, soft_deleted_at
             FROM documents WHERE id = ?1`
          )
          .bind(parsed.data.documentId)
          .first<{
            id: string;
            offering_id: string | null;
            profile_id: string | null;
            category: string;
            content_type: string;
            soft_deleted_at: string | null;
          }>(),
      ]);

      if (!room) return c.json({ error: "Deal room not configured for this offering" }, 404);
      if (!doc || doc.soft_deleted_at !== null) {
        return c.json({ error: "Document not found" }, 404);
      }
      if (doc.profile_id !== null || doc.category === "tax_k1" || doc.category === "tax_other") {
        return c.json({ error: "Profile-scoped or tax documents cannot be attached to deal room galleries" }, 400);
      }
      if (doc.offering_id !== offeringId) {
        return c.json({ error: "Gallery images must belong to the same offering" }, 400);
      }
      if (!ALLOWED_GALLERY_IMAGE_TYPES.has(doc.content_type)) {
        return c.json({ error: "Gallery items must be image/png or image/jpeg" }, 400);
      }

      const galleryId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      try {
        await db
          .prepare(
            `INSERT INTO deal_room_gallery (id, offering_id, document_id, caption, sort_order, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
          )
          .bind(
            galleryId,
            offeringId,
            parsed.data.documentId,
            parsed.data.caption ?? null,
            parsed.data.sortOrder,
            nowIso
          )
          .run();
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "Image is already in this deal room gallery" }, 409);
        }
        throw err;
      }

      return c.json({ ok: true, id: galleryId }, 201);
    }
  );

  router.delete(
    "/:offeringId/gallery/:galleryId",
    enforceManifestPolicy("DELETE /api/deal-rooms/:offeringId/gallery/:galleryId"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const galleryId = c.req.param("galleryId");
      const db = primaryDb(c.env.DB);
      const res = await db
        .prepare("DELETE FROM deal_room_gallery WHERE id = ?1 AND offering_id = ?2")
        .bind(galleryId, offeringId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) return c.json({ error: "Gallery item not found" }, 404);
      return c.json({ ok: true });
    }
  );

  // Authenticated gallery image streaming (authorized via canPrincipalAccessDealRoom!)
  router.get(
    "/:offeringId/gallery/:galleryId/image",
    enforceManifestPolicy("GET /api/deal-rooms/:offeringId/gallery/:galleryId/image"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const galleryId = c.req.param("galleryId");
      const db = primaryDb(c.env.DB);

      const allowed = await canPrincipalAccessDealRoom(db, principal, offeringId);
      if (!allowed) return c.json({ error: "Forbidden" }, 403);

      const doc = await db
        .prepare(
          `SELECT d.id, d.r2_key, d.category, d.filename, d.content_type,
                  d.plaintext_size_bytes, d.ciphertext_size_bytes, d.ciphertext_sha256,
                  d.wrapped_dek, d.meta_mac, d.profile_id, d.offering_id, d.tax_year, d.soft_deleted_at
           FROM deal_room_gallery g
           INNER JOIN documents d ON d.id = g.document_id
           WHERE g.id = ?1 AND g.offering_id = ?2`
        )
        .bind(galleryId, offeringId)
        .first<GalleryDocRow>();
      if (!doc) return c.json({ error: "Gallery image not found" }, 404);

      return streamDecryptedGalleryImage(c.env, doc);
    }
  );

  // Explicit opt-in Deal Room Document Allowlist (prevents holder-only reports from leaking when a deal room is published!)
  router.post(
    "/:offeringId/documents",
    enforceManifestPolicy("POST /api/deal-rooms/:offeringId/documents"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const parsed = attachDealRoomDocumentSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid deal room document payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [room, doc] = await Promise.all([
        db
          .prepare("SELECT offering_id FROM deal_rooms WHERE offering_id = ?1")
          .bind(offeringId)
          .first<{ offering_id: string }>(),
        db
          .prepare(
            `SELECT id, offering_id, profile_id, category, soft_deleted_at
             FROM documents WHERE id = ?1`
          )
          .bind(parsed.data.documentId)
          .first<{
            id: string;
            offering_id: string | null;
            profile_id: string | null;
            category: string;
            soft_deleted_at: string | null;
          }>(),
      ]);

      if (!room) return c.json({ error: "Deal room not configured for this offering" }, 404);
      if (!doc || doc.soft_deleted_at !== null) return c.json({ error: "Document not found" }, 404);
      if (doc.profile_id !== null || doc.category === "tax_k1" || doc.category === "tax_other") {
        return c.json({ error: "Profile-scoped or tax documents cannot be attached to a deal room" }, 400);
      }
      if (doc.offering_id !== offeringId) {
        return c.json({ error: "Document must belong to the same offering" }, 400);
      }

      const linkId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      try {
        await db
          .prepare(
            `INSERT INTO deal_room_documents (id, offering_id, document_id, sort_order, added_by_user_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
          )
          .bind(linkId, offeringId, parsed.data.documentId, parsed.data.sortOrder, principal.userId, nowIso)
          .run();
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "Document is already attached to this deal room" }, 409);
        }
        throw err;
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.document_attached",
        targetType: "deal_room",
        targetId: offeringId,
        metadata: { docLinkId: linkId, documentId: parsed.data.documentId },
      });

      return c.json({ ok: true, id: linkId }, 201);
    }
  );

  router.delete(
    "/:offeringId/documents/:docLinkId",
    enforceManifestPolicy("DELETE /api/deal-rooms/:offeringId/documents/:docLinkId"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const docLinkId = c.req.param("docLinkId");
      const db = primaryDb(c.env.DB);
      const res = await db
        .prepare("DELETE FROM deal_room_documents WHERE id = ?1 AND offering_id = ?2")
        .bind(docLinkId, offeringId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Deal room document attachment not found" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.document_detached",
        targetType: "deal_room",
        targetId: offeringId,
        metadata: { docLinkId },
      });

      return c.json({ ok: true });
    }
  );

  // 506(b) Investor / Tag Access Control
  router.get(
    "/:offeringId/access",
    enforceManifestPolicy("GET /api/deal-rooms/:offeringId/access"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const db = primaryDb(c.env.DB);
      const { results } = await db
        .prepare(
          `SELECT a.id, a.offering_id, a.contact_id, a.tag_id, a.created_at,
                  ct.full_name AS contact_name, ct.email AS contact_email,
                  t.name AS tag_name, t.color AS tag_color
           FROM deal_room_access a
           LEFT JOIN contacts ct ON ct.id = a.contact_id
           LEFT JOIN tags t ON t.id = a.tag_id
           WHERE a.offering_id = ?1
           ORDER BY a.created_at DESC`
        )
        .bind(offeringId)
        .all();
      return c.json({ accessGrants: results });
    }
  );

  router.post(
    "/:offeringId/access",
    enforceManifestPolicy("POST /api/deal-rooms/:offeringId/access"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const parsed = grantAccessSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Provide exactly one of contactId or tagId" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const room = await db
        .prepare("SELECT offering_id FROM deal_rooms WHERE offering_id = ?1")
        .bind(offeringId)
        .first<{ offering_id: string }>();
      if (!room) return c.json({ error: "Deal room not configured for this offering" }, 404);

      if (parsed.data.contactId) {
        const contact = await db
          .prepare("SELECT id FROM contacts WHERE id = ?1 AND status != 'archived'")
          .bind(parsed.data.contactId)
          .first<{ id: string }>();
        if (!contact) return c.json({ error: "Contact not found" }, 404);
      }
      if (parsed.data.tagId) {
        const tag = await db
          .prepare("SELECT id FROM tags WHERE id = ?1")
          .bind(parsed.data.tagId)
          .first<{ id: string }>();
        if (!tag) return c.json({ error: "Tag not found" }, 404);
      }

      const accessId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      try {
        await db
          .prepare(
            `INSERT INTO deal_room_access (id, offering_id, contact_id, tag_id, granted_by_user_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
          )
          .bind(
            accessId,
            offeringId,
            parsed.data.contactId ?? null,
            parsed.data.tagId ?? null,
            principal.userId,
            nowIso
          )
          .run();
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "Access grant already exists" }, 409);
        }
        throw err;
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.access_granted",
        targetType: "deal_room",
        targetId: offeringId,
        metadata: {
          accessId,
          contactId: parsed.data.contactId ?? null,
          tagId: parsed.data.tagId ?? null,
        },
      });

      return c.json({ ok: true, id: accessId }, 201);
    }
  );

  router.delete(
    "/:offeringId/access/:accessId",
    enforceManifestPolicy("DELETE /api/deal-rooms/:offeringId/access/:accessId"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const accessId = c.req.param("accessId");
      const db = primaryDb(c.env.DB);
      const res = await db
        .prepare("DELETE FROM deal_room_access WHERE id = ?1 AND offering_id = ?2")
        .bind(accessId, offeringId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) return c.json({ error: "Access grant not found" }, 404);

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.access_revoked",
        targetType: "deal_room",
        targetId: offeringId,
        metadata: { accessId },
      });

      return c.json({ ok: true });
    }
  );

  // Sponsor Soft Commitments & Waitlist Queue
  router.get(
    "/:offeringId/soft-commitments",
    enforceManifestPolicy("GET /api/deal-rooms/:offeringId/soft-commitments"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const db = primaryDb(c.env.DB);
      const { results } = await db
        .prepare(
          `SELECT sc.id, sc.offering_id, sc.contact_id, sc.profile_id, sc.submitted_by_user_id,
                  sc.prospect_name, sc.prospect_email, sc.amount_cents, sc.status, sc.source,
                  sc.accredited_attestation, sc.notes, sc.reviewed_at, sc.created_at, sc.updated_at,
                  ct.full_name AS contact_name, ct.email AS contact_email,
                  p.profile_name, u.full_name AS reviewed_by_name
           FROM soft_commitments sc
           LEFT JOIN contacts ct ON ct.id = sc.contact_id
           LEFT JOIN investor_profiles p ON p.id = sc.profile_id
           LEFT JOIN users u ON u.id = sc.reviewed_by_user_id
           WHERE sc.offering_id = ?1
           ORDER BY sc.created_at DESC LIMIT 200`
        )
        .bind(offeringId)
        .all();
      return c.json({ softCommitments: results });
    }
  );

  router.patch(
    "/:offeringId/soft-commitments/:commitmentId",
    enforceManifestPolicy("PATCH /api/deal-rooms/:offeringId/soft-commitments/:commitmentId"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const commitmentId = c.req.param("commitmentId");
      const parsed = reviewSoftCommitmentSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid soft commitment review payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const existing = await db
        .prepare("SELECT id, status FROM soft_commitments WHERE id = ?1 AND offering_id = ?2")
        .bind(commitmentId, offeringId)
        .first<{ id: string; status: string }>();
      if (!existing) return c.json({ error: "Soft commitment not found" }, 404);
      if (existing.status === "withdrawn") {
        return c.json({ error: "Cannot review a withdrawn soft commitment" }, 409);
      }

      const nowIso = new Date().toISOString();
      const updRes = await db
        .prepare(
          `UPDATE soft_commitments
           SET status = ?1, notes = COALESCE(?2, notes),
               reviewed_by_user_id = ?3, reviewed_at = ?4, updated_at = ?4
           WHERE id = ?5 AND offering_id = ?6 AND status != 'withdrawn'`
        )
        .bind(
          parsed.data.status,
          parsed.data.notes ?? null,
          principal.userId,
          nowIso,
          commitmentId,
          offeringId
        )
        .run();
      if ((updRes.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Cannot review a withdrawn soft commitment" }, 409);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.soft_commitment_reviewed",
        targetType: "soft_commitment",
        targetId: commitmentId,
        metadata: { offeringId, status: parsed.data.status },
      });

      return c.json({ ok: true, status: parsed.data.status });
    }
  );

  // Offering Insights (unique viewers, total views, visit history, survey breakdown, soft commitment totals)
  router.get(
    "/:offeringId/insights",
    enforceManifestPolicy("GET /api/deal-rooms/:offeringId/insights"),
    async (c) => {
      const offeringId = c.req.param("offeringId");
      const db = primaryDb(c.env.DB);

      const room = await db
        .prepare(
          `SELECT dr.offering_id, o.name AS offering_name, o.target_raise_cents
           FROM deal_rooms dr
           INNER JOIN offerings o ON o.id = dr.offering_id
           WHERE dr.offering_id = ?1`
        )
        .bind(offeringId)
        .first<{ offering_id: string; offering_name: string; target_raise_cents: number | null }>();
      if (!room) return c.json({ error: "Deal room not found" }, 404);

      const [viewSummary, tabBreakdown, recentVisits, commitmentSummary, surveyBreakdown, surveyResponses] =
        await Promise.all([
          db
            .prepare(
              `SELECT
                 COUNT(*) AS total_views,
                 COUNT(DISTINCT user_id) AS unique_authenticated_viewers,
                 SUM(CASE WHEN source = 'public_506c' THEN 1 ELSE 0 END) AS public_views,
                 COALESCE(SUM(duration_seconds), 0) AS total_duration_seconds
               FROM offering_views WHERE offering_id = ?1`
            )
            .bind(offeringId)
            .first<{
              total_views: number;
              unique_authenticated_viewers: number;
              public_views: number;
              total_duration_seconds: number;
            }>(),
          db
            .prepare(
              `SELECT tab_slug, COUNT(*) AS views, COALESCE(SUM(duration_seconds), 0) AS duration_seconds
               FROM offering_views WHERE offering_id = ?1
               GROUP BY tab_slug ORDER BY views DESC`
            )
            .bind(offeringId)
            .all(),
          db
            .prepare(
              `SELECT ov.id, ov.tab_slug, ov.duration_seconds, ov.source, ov.viewed_at,
                      u.full_name AS viewer_name, u.email AS viewer_email,
                      ct.full_name AS contact_name
               FROM offering_views ov
               LEFT JOIN users u ON u.id = ov.user_id
               LEFT JOIN contacts ct ON ct.id = ov.contact_id
               WHERE ov.offering_id = ?1
               ORDER BY ov.viewed_at DESC LIMIT 100`
            )
            .bind(offeringId)
            .all(),
          db
            .prepare(
              `SELECT status, COUNT(*) AS count, COALESCE(SUM(amount_cents), 0) AS total_cents
               FROM soft_commitments WHERE offering_id = ?1
               GROUP BY status`
            )
            .bind(offeringId)
            .all<{ status: string; count: number; total_cents: number }>(),
          db
            .prepare(
              `SELECT interest_level, COUNT(*) AS count
               FROM offering_survey_responses WHERE offering_id = ?1
               GROUP BY interest_level`
            )
            .bind(offeringId)
            .all<{ interest_level: string; count: number }>(),
          db
            .prepare(
              `SELECT r.id, r.interest_level, r.feedback, r.updated_at,
                      u.full_name AS investor_name, u.email AS investor_email
               FROM offering_survey_responses r
               INNER JOIN users u ON u.id = r.user_id
               WHERE r.offering_id = ?1
               ORDER BY r.updated_at DESC LIMIT 100`
            )
            .bind(offeringId)
            .all(),
        ]);

      return c.json({
        offeringId,
        offeringName: room.offering_name,
        targetRaiseCents: room.target_raise_cents,
        views: {
          totalViews: viewSummary?.total_views ?? 0,
          uniqueAuthenticatedViewers: viewSummary?.unique_authenticated_viewers ?? 0,
          publicViews: viewSummary?.public_views ?? 0,
          totalDurationSeconds: viewSummary?.total_duration_seconds ?? 0,
          byTab: tabBreakdown.results,
          recentVisits: recentVisits.results,
        },
        softCommitmentsByStatus: commitmentSummary.results,
        survey: {
          breakdown: surveyBreakdown.results,
          responses: surveyResponses.results,
        },
      });
    }
  );

  return router;
}

// ─────────────────────────────── PUBLIC 506(c) DEAL ROOM ROUTES (/api/public/deal-rooms) ───────────────────────────────

export function createPublicDealRoomRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // Public 506(c) listing: STRICTLY ONLY published public_506c deal rooms on 506c offerings!
  router.get("/", enforceManifestPolicy("GET /api/public/deal-rooms"), async (c) => {
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT
           o.id AS offering_id, o.name AS offering_name, o.slug, o.asset_type, o.location,
           o.status AS offering_status, o.target_raise_cents,
           dr.headline, dr.target_irr_bps, dr.target_equity_multiple_bps,
           dr.hold_period_months, dr.minimum_investment_cents, dr.funding_deadline,
           dr.allow_soft_commitments, dr.waitlist_enabled, dr.published_at
         FROM deal_rooms dr
         INNER JOIN offerings o ON o.id = dr.offering_id
         WHERE dr.is_published = 1
           AND dr.visibility = 'public_506c'
           AND o.offering_rule = '506c'
         ORDER BY dr.published_at DESC LIMIT 50`
      )
      .all();

    return c.json({ dealRooms: results });
  });

  // Public 506(c) deal page by slug: NEVER leaks 506(b) rooms, unpublished drafts, investor PII, or internal docs!
  router.get("/:slug", enforceManifestPolicy("GET /api/public/deal-rooms/:slug"), async (c) => {
    const slug = c.req.param("slug").trim().toLowerCase();
    const db = primaryDb(c.env.DB);

    const room = await db
      .prepare(
        `SELECT
           o.id AS offering_id, o.name AS offering_name, o.slug, o.asset_type, o.location,
           o.status AS offering_status, o.target_raise_cents,
           dr.headline, dr.summary_html, dr.target_irr_bps, dr.target_equity_multiple_bps,
           dr.hold_period_months, dr.minimum_investment_cents, dr.funding_deadline,
           dr.allow_soft_commitments, dr.waitlist_enabled, dr.published_at
         FROM deal_rooms dr
         INNER JOIN offerings o ON o.id = dr.offering_id
         WHERE LOWER(o.slug) = ?1
           AND dr.is_published = 1
           AND dr.visibility = 'public_506c'
           AND o.offering_rule = '506c'`
      )
      .bind(slug)
      .first<Record<string, unknown> & { offering_id: string }>();

    if (!room) return c.json({ error: "Deal room not found" }, 404);

    const [tabsRes, galleryRes] = await Promise.all([
      db
        .prepare(
          `SELECT id, title, slug, body_html, sort_order
           FROM deal_room_tabs WHERE offering_id = ?1 ORDER BY sort_order ASC, created_at ASC`
        )
        .bind(room.offering_id)
        .all(),
      db
        .prepare(
          `SELECT g.id, g.caption, g.sort_order, d.content_type
           FROM deal_room_gallery g
           INNER JOIN documents d ON d.id = g.document_id
           WHERE g.offering_id = ?1
             AND d.soft_deleted_at IS NULL
             AND d.profile_id IS NULL
             AND d.category NOT IN ('tax_k1', 'tax_other')
             AND d.content_type IN ('image/png', 'image/jpeg')
           ORDER BY g.sort_order ASC, g.created_at ASC`
        )
        .bind(room.offering_id)
        .all(),
    ]);

    return c.json({
      dealRoom: room,
      tabs: tabsRes.results,
      gallery: galleryRes.results,
    });
  });

  // Public 506(c) gallery image stream (strictly ONLY published 506(c) rooms + raster PNG/JPEG!)
  router.get(
    "/:slug/gallery/:galleryId",
    enforceManifestPolicy("GET /api/public/deal-rooms/:slug/gallery/:galleryId"),
    async (c) => {
      const slug = c.req.param("slug").trim().toLowerCase();
      const galleryId = c.req.param("galleryId");
      const db = primaryDb(c.env.DB);

      const doc = await db
        .prepare(
          `SELECT d.id, d.r2_key, d.category, d.filename, d.content_type,
                  d.plaintext_size_bytes, d.ciphertext_size_bytes, d.ciphertext_sha256,
                  d.wrapped_dek, d.meta_mac, d.profile_id, d.offering_id, d.tax_year, d.soft_deleted_at
           FROM deal_room_gallery g
           INNER JOIN deal_rooms dr ON dr.offering_id = g.offering_id
           INNER JOIN offerings o ON o.id = dr.offering_id
           INNER JOIN documents d ON d.id = g.document_id
           WHERE g.id = ?1
             AND LOWER(o.slug) = ?2
             AND dr.is_published = 1
             AND dr.visibility = 'public_506c'
             AND o.offering_rule = '506c'`
        )
        .bind(galleryId, slug)
        .first<GalleryDocRow>();

      if (!doc) return c.json({ error: "Gallery image not found" }, 404);
      return streamDecryptedGalleryImage(c.env, doc);
    }
  );

  // Public 506(c) soft commitment / waitlist submission (fail-closed Turnstile + SecurityLimiter IP rate limit!)
  router.post(
    "/:slug/interest",
    enforceManifestPolicy("POST /api/public/deal-rooms/:slug/interest"),
    async (c) => {
      const slug = c.req.param("slug").trim().toLowerCase();
      const parsed = publicInterestSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid interest submission payload", details: parsed.error.flatten() }, 400);
      }

      const ip = c.req.header("CF-Connecting-IP") ?? "unknown";
      const rate = await hitRateLimiter(c.env, `deal-interest-ip:${ip}`, 15 * 60 * 1000, 5);
      if (!rate.allowed) {
        return c.json(
          { error: "Too many submissions; please wait and try again" },
          429,
          { "Retry-After": String(Math.ceil(rate.retryAfterMs / 1000)) }
        );
      }

      const db = primaryDb(c.env.DB);
      const [firm, ring, room] = await Promise.all([
        db
          .prepare(
            "SELECT canonical_domain, turnstile_site_key, turnstile_secret_key_enc FROM firm_settings WHERE id = 'default'"
          )
          .first<{
            canonical_domain: string | null;
            turnstile_site_key: string | null;
            turnstile_secret_key_enc: string | null;
          }>(),
        resolveDealRoomKeyRing(c.env),
        db
          .prepare(
            `SELECT dr.offering_id, dr.minimum_investment_cents, dr.allow_soft_commitments,
                    dr.waitlist_enabled, o.status AS offering_status
             FROM deal_rooms dr
             INNER JOIN offerings o ON o.id = dr.offering_id
             WHERE LOWER(o.slug) = ?1
               AND dr.is_published = 1
               AND dr.visibility = 'public_506c'
               AND o.offering_rule = '506c'`
          )
          .bind(slug)
          .first<{
            offering_id: string;
            minimum_investment_cents: number | null;
            allow_soft_commitments: number;
            waitlist_enabled: number;
            offering_status: string;
          }>(),
      ]);

      if (!room) return c.json({ error: "Deal room not found" }, 404);

      const tsConfig = await resolveTurnstileConfig({
        env: c.env,
        ring,
        firmSiteKey: firm?.turnstile_site_key ?? null,
        firmSecretKeyEnc: firm?.turnstile_secret_key_enc ?? null,
      });
      const tsCheck = await verifyTurnstileToken({
        request: c.req.raw,
        env: c.env,
        config: tsConfig,
        token: parsed.data.turnstileToken,
        expectedHostname: firm?.canonical_domain ?? null,
        expectedAction: "deal_interest",
      });
      if (!tsCheck.ok) {
        return c.json({ error: tsCheck.reason }, 403);
      }

      const canSubmitOpen = room.allow_soft_commitments === 1 && room.offering_status === "open";
      const canWaitlist = room.waitlist_enabled === 1;
      if (!canSubmitOpen && !canWaitlist) {
        return c.json({ error: "Soft commitments and waitlist are closed for this offering" }, 400);
      }
      if (
        room.minimum_investment_cents !== null &&
        parsed.data.amountCents < room.minimum_investment_cents
      ) {
        return c.json(
          { error: `Minimum commitment is $${(room.minimum_investment_cents / 100).toLocaleString()}` },
          400
        );
      }

      const status = canSubmitOpen ? "submitted" : "waitlisted";
      const id = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      await db
        .prepare(
          `INSERT INTO soft_commitments (
             id, offering_id, contact_id, profile_id, submitted_by_user_id,
             prospect_name, prospect_email, amount_cents, status, source,
             accredited_attestation, notes, created_at, updated_at
           ) VALUES (?1, ?2, NULL, NULL, NULL, ?3, ?4, ?5, ?6, 'public_506c', 1, ?7, ?8, ?8)`
        )
        .bind(
          id,
          room.offering_id,
          parsed.data.name,
          parsed.data.email.toLowerCase(),
          parsed.data.amountCents,
          status,
          parsed.data.notes ?? null,
          nowIso
        )
        .run();

      await appendAuditLog(c.env, {
        actorId: null,
        actorRole: "public",
        action: "deal_room.soft_commitment_submitted",
        targetType: "soft_commitment",
        targetId: id,
        metadata: { offeringId: room.offering_id, source: "public_506c", status },
      }).catch(() => {});

      await scheduleSignedWebhooks(c, db, "soft_commitment.submitted", {
        commitmentId: id,
        offeringId: room.offering_id,
        amountCents: parsed.data.amountCents,
        status,
        source: "public_506c",
      });

      return c.json({ ok: true, id, status }, 201);
    }
  );

  // Public 506(c) view tracking (rate-limited by IP)
  router.post(
    "/:slug/views",
    enforceManifestPolicy("POST /api/public/deal-rooms/:slug/views"),
    async (c) => {
      const slug = c.req.param("slug").trim().toLowerCase();
      const parsed = recordViewSchema.safeParse(await c.req.json().catch(() => ({})));
      if (!parsed.success) return c.json({ error: "Invalid view payload" }, 400);

      const ip = c.req.header("CF-Connecting-IP") ?? "unknown";
      const rate = await hitRateLimiter(c.env, `deal-view-ip:${ip}`, 60_000, 30);
      if (!rate.allowed) {
        return c.json({ ok: true }); // drop excess telemetry silently
      }

      const db = primaryDb(c.env.DB);
      const room = await db
        .prepare(
          `SELECT dr.offering_id
           FROM deal_rooms dr
           INNER JOIN offerings o ON o.id = dr.offering_id
           WHERE LOWER(o.slug) = ?1
             AND dr.is_published = 1
             AND dr.visibility = 'public_506c'
             AND o.offering_rule = '506c'`
        )
        .bind(slug)
        .first<{ offering_id: string }>();
      if (!room) return c.json({ error: "Deal room not found" }, 404);

      await db
        .prepare(
          `INSERT INTO offering_views (id, offering_id, user_id, contact_id, tab_slug, duration_seconds, source, viewed_at)
           VALUES (?1, ?2, NULL, NULL, ?3, ?4, 'public_506c', ?5)`
        )
        .bind(
          crypto.randomUUID(),
          room.offering_id,
          parsed.data.tabSlug,
          parsed.data.durationSeconds,
          new Date().toISOString()
        )
        .run();

      return c.json({ ok: true });
    }
  );

  return router;
}

// ─────────────────────────────── LP PORTAL DEAL ROOM ROUTES (/api/portal/deal-rooms) ───────────────────────────────

export function createPortalDealRoomRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // List deal rooms accessible to this authenticated principal (enforces 506(b) explicit contact/tag/holding access!)
  router.get("/", enforceManifestPolicy("GET /api/portal/deal-rooms"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);

    if (isInternalSponsorRole(principal.role)) {
      const { results } = await db
        .prepare(
          `SELECT
             o.id AS offering_id, o.name AS offering_name, o.slug, o.asset_type, o.location,
             o.status AS offering_status, o.offering_rule, o.target_raise_cents,
             dr.visibility, dr.is_published, dr.headline, dr.target_irr_bps,
             dr.target_equity_multiple_bps, dr.hold_period_months, dr.minimum_investment_cents,
             dr.funding_deadline, dr.allow_soft_commitments, dr.waitlist_enabled, dr.published_at
           FROM deal_rooms dr
           INNER JOIN offerings o ON o.id = dr.offering_id
           ORDER BY dr.updated_at DESC LIMIT 100`
        )
        .all();
      return c.json({ dealRooms: results });
    }

    const { results } = await db
      .prepare(
        `SELECT DISTINCT
           o.id AS offering_id, o.name AS offering_name, o.slug, o.asset_type, o.location,
           o.status AS offering_status, o.offering_rule, o.target_raise_cents,
           dr.visibility, dr.is_published, dr.headline, dr.target_irr_bps,
           dr.target_equity_multiple_bps, dr.hold_period_months, dr.minimum_investment_cents,
           dr.funding_deadline, dr.allow_soft_commitments, dr.waitlist_enabled, dr.published_at
         FROM deal_rooms dr
         INNER JOIN offerings o ON o.id = dr.offering_id
         WHERE dr.is_published = 1
           AND (
             (dr.visibility = 'public_506c' AND o.offering_rule = '506c')
             OR EXISTS (
               SELECT 1 FROM deal_room_access dra
               INNER JOIN contacts c ON c.id = dra.contact_id
               WHERE dra.offering_id = dr.offering_id AND c.user_id = ?1 AND c.status != 'archived'
             )
             OR EXISTS (
               SELECT 1 FROM deal_room_access dra
               INNER JOIN contact_tags ct ON ct.tag_id = dra.tag_id
               INNER JOIN contacts c ON c.id = ct.contact_id
               WHERE dra.offering_id = dr.offering_id AND c.user_id = ?1 AND c.status != 'archived'
             )
             OR EXISTS (
               SELECT 1 FROM holdings h
               INNER JOIN investor_profiles p ON p.id = h.profile_id
               INNER JOIN contacts c ON c.id = p.contact_id
               LEFT JOIN profile_shares ps
                 ON ps.profile_id = p.id
                 AND ps.shared_with_user_id = ?1
                 AND ps.revoked_at IS NULL
                 AND ps.permission IN ('viewer', 'co_signer')
               WHERE h.offering_id = dr.offering_id
                 AND h.status IN ('committed', 'active')
                 AND (c.user_id = ?1 OR ps.id IS NOT NULL)
             )
           )
         ORDER BY dr.published_at DESC LIMIT 100`
      )
      .bind(principal.userId)
      .all();

    return c.json({ dealRooms: results });
  });

  // Get single deal room detail for authenticated LP (tabs, gallery, offering documents, user's own commitments & survey)
  router.get("/:slug", enforceManifestPolicy("GET /api/portal/deal-rooms/:slug"), async (c) => {
    const principal = c.get("principal")!;
    const slug = c.req.param("slug").trim().toLowerCase();
    const db = primaryDb(c.env.DB);

    const room = await db
      .prepare(
        `SELECT
           o.id AS offering_id, o.name AS offering_name, o.slug, o.entity_name, o.asset_type,
           o.location, o.status AS offering_status, o.offering_rule, o.target_raise_cents,
           dr.visibility, dr.is_published, dr.headline, dr.summary_html,
           dr.target_irr_bps, dr.target_equity_multiple_bps, dr.hold_period_months,
           dr.minimum_investment_cents, dr.funding_deadline, dr.allow_soft_commitments,
           dr.waitlist_enabled, dr.survey_question, dr.published_at
         FROM deal_rooms dr
         INNER JOIN offerings o ON o.id = dr.offering_id
         WHERE LOWER(o.slug) = ?1`
      )
      .bind(slug)
      .first<Record<string, unknown> & { offering_id: string }>();

    if (!room) return c.json({ error: "Deal room not found" }, 404);

    const allowed = await canPrincipalAccessDealRoom(db, principal, room.offering_id);
    if (!allowed) {
      // Return 404 for unauthorized 506(b) rooms so LPs cannot enumerate private offerings by slug!
      return c.json({ error: "Deal room not found" }, 404);
    }

    const [tabsRes, galleryRes, docsRes, myCommitmentsRes, mySurvey] = await Promise.all([
      db
        .prepare(
          `SELECT id, title, slug, body_html, sort_order
           FROM deal_room_tabs WHERE offering_id = ?1 ORDER BY sort_order ASC, created_at ASC`
        )
        .bind(room.offering_id)
        .all(),
      db
        .prepare(
          `SELECT g.id, g.caption, g.sort_order, d.content_type
           FROM deal_room_gallery g
           INNER JOIN documents d ON d.id = g.document_id
           WHERE g.offering_id = ?1
             AND d.soft_deleted_at IS NULL
             AND d.profile_id IS NULL
             AND d.category NOT IN ('tax_k1', 'tax_other')
             AND d.content_type IN ('image/png', 'image/jpeg')
           ORDER BY g.sort_order ASC, g.created_at ASC`
        )
        .bind(room.offering_id)
        .all(),
      db
        .prepare(
          `SELECT d.id, d.category, d.title, d.filename, d.content_type, d.plaintext_size_bytes, d.created_at
           FROM deal_room_documents drd
           INNER JOIN documents d ON d.id = drd.document_id
           WHERE drd.offering_id = ?1
             AND d.offering_id = ?1
             AND d.profile_id IS NULL
             AND d.soft_deleted_at IS NULL
             AND d.category NOT IN ('tax_k1', 'tax_other')
           ORDER BY drd.sort_order ASC, drd.created_at ASC LIMIT 100`
        )
        .bind(room.offering_id)
        .all(),
      db
        .prepare(
          `SELECT id, profile_id, amount_cents, status, notes, created_at, updated_at
           FROM soft_commitments
           WHERE offering_id = ?1 AND submitted_by_user_id = ?2
           ORDER BY created_at DESC LIMIT 20`
        )
        .bind(room.offering_id, principal.userId)
        .all(),
      db
        .prepare(
          `SELECT interest_level, feedback, updated_at
           FROM offering_survey_responses
           WHERE offering_id = ?1 AND user_id = ?2`
        )
        .bind(room.offering_id, principal.userId)
        .first(),
    ]);

    return c.json({
      dealRoom: room,
      tabs: tabsRes.results,
      gallery: galleryRes.results,
      documents: docsRes.results,
      mySoftCommitments: myCommitmentsRes.results,
      mySurvey: mySurvey ?? null,
    });
  });

  // LP Soft Commitment / Waitlist submission
  router.post(
    "/:offeringId/soft-commitments",
    enforceManifestPolicy("POST /api/portal/deal-rooms/:offeringId/soft-commitments"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const parsed = portalSoftCommitmentSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid soft commitment payload", details: parsed.error.flatten() }, 400);
      }

      const db = primaryDb(c.env.DB);
      const allowed = await canPrincipalAccessDealRoom(db, principal, offeringId);
      if (!allowed) return c.json({ error: "Deal room not found" }, 404);

      const room = await db
        .prepare(
          `SELECT dr.offering_id, dr.is_published, dr.minimum_investment_cents,
                  dr.allow_soft_commitments, dr.waitlist_enabled, o.status AS offering_status
           FROM deal_rooms dr
           INNER JOIN offerings o ON o.id = dr.offering_id
           WHERE dr.offering_id = ?1`
        )
        .bind(offeringId)
        .first<{
          offering_id: string;
          is_published: number;
          minimum_investment_cents: number | null;
          allow_soft_commitments: number;
          waitlist_enabled: number;
          offering_status: string;
        }>();
      if (!room || room.is_published !== 1) {
        return c.json({ error: "Deal room is not open for commitments" }, 404);
      }
      const canSubmitOpen = room.allow_soft_commitments === 1 && room.offering_status === "open";
      const canWaitlist = room.waitlist_enabled === 1;
      if (!canSubmitOpen && !canWaitlist) {
        return c.json({ error: "Soft commitments and waitlist are closed for this offering" }, 400);
      }
      if (
        room.minimum_investment_cents !== null &&
        parsed.data.amountCents < room.minimum_investment_cents
      ) {
        return c.json(
          { error: `Minimum commitment is $${(room.minimum_investment_cents / 100).toLocaleString()}` },
          400
        );
      }

      if (parsed.data.profileId) {
        const profAccess = await getProfileAccessForPrincipal(db, principal, parsed.data.profileId);
        // Strictly profile owner or co_signer may commit on behalf of an investing entity (never sponsor_member on an investor's behalf!).
        if (!profAccess || (profAccess !== "owner" && profAccess !== "co_signer")) {
          return c.json({ error: "Forbidden for selected investor profile" }, 403);
        }
      }

      const contact = await db
        .prepare("SELECT id FROM contacts WHERE user_id = ?1 AND status != 'archived' LIMIT 1")
        .bind(principal.userId)
        .first<{ id: string }>();

      const status = canSubmitOpen ? "submitted" : "waitlisted";
      const id = crypto.randomUUID();
      const nowIso = new Date().toISOString();

      await db
        .prepare(
          `INSERT INTO soft_commitments (
             id, offering_id, contact_id, profile_id, submitted_by_user_id,
             prospect_name, prospect_email, amount_cents, status, source,
             accredited_attestation, notes, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'portal', ?10, ?11, ?12, ?12)`
        )
        .bind(
          id,
          offeringId,
          contact?.id ?? null,
          parsed.data.profileId ?? null,
          principal.userId,
          principal.fullName,
          principal.email.toLowerCase(),
          parsed.data.amountCents,
          status,
          parsed.data.accreditedAttestation ? 1 : 0,
          parsed.data.notes ?? null,
          nowIso
        )
        .run();

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.soft_commitment_submitted",
        targetType: "soft_commitment",
        targetId: id,
        metadata: {
          offeringId,
          profileId: parsed.data.profileId ?? null,
          amountCents: parsed.data.amountCents,
          status,
        },
      });

      await scheduleSignedWebhooks(c, db, "soft_commitment.submitted", {
        commitmentId: id,
        offeringId,
        amountCents: parsed.data.amountCents,
        status,
        source: "portal",
      });

      return c.json({ ok: true, id, status }, 201);
    }
  );

  // LP withdraws their own pending/waitlisted soft commitment
  router.delete(
    "/:offeringId/soft-commitments/:commitmentId",
    enforceManifestPolicy("DELETE /api/portal/deal-rooms/:offeringId/soft-commitments/:commitmentId"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const commitmentId = c.req.param("commitmentId");
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const res = await db
        .prepare(
          `UPDATE soft_commitments
           SET status = 'withdrawn', updated_at = ?1
           WHERE id = ?2 AND offering_id = ?3 AND submitted_by_user_id = ?4
             AND status IN ('submitted', 'waitlisted')`
        )
        .bind(nowIso, commitmentId, offeringId, principal.userId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Withdrawable soft commitment not found" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "deal_room.soft_commitment_withdrawn",
        targetType: "soft_commitment",
        targetId: commitmentId,
        metadata: { offeringId },
      });

      return c.json({ ok: true });
    }
  );

  // Record Offering Insights view / tab visit
  router.post(
    "/:offeringId/views",
    enforceManifestPolicy("POST /api/portal/deal-rooms/:offeringId/views"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const parsed = recordViewSchema.safeParse(await c.req.json().catch(() => ({})));
      if (!parsed.success) return c.json({ error: "Invalid view payload" }, 400);

      const db = primaryDb(c.env.DB);
      const allowed = await canPrincipalAccessDealRoom(db, principal, offeringId);
      if (!allowed) return c.json({ error: "Deal room not found" }, 404);

      // Do not inflate LP Offering Insights with internal sponsor preview clicks!
      if (isInternalSponsorRole(principal.role)) {
        return c.json({ ok: true, recorded: false });
      }

      // Per-user rate limit so a noisy client cannot spam Offering Insights view records
      const rate = await hitRateLimiter(c.env, `deal-view-user:${principal.userId}`, 60_000, 60);
      if (!rate.allowed) {
        return c.json({ ok: true, recorded: false });
      }

      const contact = await db
        .prepare("SELECT id FROM contacts WHERE user_id = ?1 AND status != 'archived' LIMIT 1")
        .bind(principal.userId)
        .first<{ id: string }>();

      await db
        .prepare(
          `INSERT INTO offering_views (id, offering_id, user_id, contact_id, tab_slug, duration_seconds, source, viewed_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'portal', ?7)`
        )
        .bind(
          crypto.randomUUID(),
          offeringId,
          principal.userId,
          contact?.id ?? null,
          parsed.data.tabSlug,
          parsed.data.durationSeconds,
          new Date().toISOString()
        )
        .run();

      return c.json({ ok: true, recorded: true });
    }
  );

  // Submit / update optional LP deal interest survey
  router.post(
    "/:offeringId/survey",
    enforceManifestPolicy("POST /api/portal/deal-rooms/:offeringId/survey"),
    async (c) => {
      const principal = c.get("principal")!;
      const offeringId = c.req.param("offeringId");
      const parsed = surveyResponseSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) return c.json({ error: "Invalid survey payload" }, 400);

      const db = primaryDb(c.env.DB);
      const allowed = await canPrincipalAccessDealRoom(db, principal, offeringId);
      if (!allowed) return c.json({ error: "Deal room not found" }, 404);

      const contact = await db
        .prepare("SELECT id FROM contacts WHERE user_id = ?1 AND status != 'archived' LIMIT 1")
        .bind(principal.userId)
        .first<{ id: string }>();
      const nowIso = new Date().toISOString();

      await db
        .prepare(
          `INSERT INTO offering_survey_responses (
             id, offering_id, user_id, contact_id, interest_level, feedback, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
           ON CONFLICT(offering_id, user_id) DO UPDATE SET
             interest_level = excluded.interest_level,
             feedback = excluded.feedback,
             updated_at = excluded.updated_at`
        )
        .bind(
          crypto.randomUUID(),
          offeringId,
          principal.userId,
          contact?.id ?? null,
          parsed.data.interestLevel,
          parsed.data.feedback ?? null,
          nowIso
        )
        .run();

      return c.json({ ok: true });
    }
  );

  return router;
}
