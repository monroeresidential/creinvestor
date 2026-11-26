import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { htmlToPlainText, sanitizeUpdateHtml } from "@server/security/html-sanitize";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";

const AUDIENCE_TYPES = ["all_active", "offering", "tag"] as const;
const DELIVERY_MODES = ["notification_only", "full_body"] as const;
const TAX_CATEGORIES = new Set(["tax_k1", "tax_other"]);

const createUpdateSchema = z.object({
  title: z.string().trim().min(1).max(200),
  subject: z.string().trim().min(1).max(200),
  bodyHtml: z.string().min(1).max(100_000),
  audienceType: z.enum(AUDIENCE_TYPES),
  offeringId: z.string().uuid().nullable().optional(),
  tagId: z.string().uuid().nullable().optional(),
  includePerformanceSummary: z.boolean().optional(),
  emailDeliveryMode: z.enum(DELIVERY_MODES).optional(),
  attachmentDocIds: z.array(z.string().uuid()).max(20).optional(),
});

const updateDraftSchema = createUpdateSchema.partial();

async function validateAttachmentsNonTax(
  db: D1DatabaseSession | D1Database,
  docIds: string[]
): Promise<{ ok: true; ids: string[] } | { ok: false; error: string }> {
  const unique = [...new Set(docIds)];
  if (unique.length === 0) return { ok: true, ids: [] };

  const placeholders = unique.map((_, i) => `?${i + 1}`).join(", ");
  const { results } = await db
    .prepare(
      `SELECT id, category, profile_id, soft_deleted_at FROM documents WHERE id IN (${placeholders})`
    )
    .bind(...unique)
    .all<{ id: string; category: string; profile_id: string | null; soft_deleted_at: string | null }>();

  if (results.length !== unique.length) {
    return { ok: false, error: "One or more attached document IDs do not exist" };
  }
  for (const doc of results) {
    if (doc.soft_deleted_at !== null) {
      return { ok: false, error: "Cannot attach a soft-deleted document" };
    }
    if (TAX_CATEGORIES.has(doc.category)) {
      return {
        ok: false,
        error: "Tax documents (K-1 / tax_other) can never be attached to investor updates",
      };
    }
    if (doc.profile_id !== null) {
      return {
        ok: false,
        error: "Investor-specific (profile-scoped) documents cannot be attached to broadcast updates",
      };
    }
  }
  return { ok: true, ids: unique };
}

async function resolveUpdateAudienceContacts(
  db: D1DatabaseSession | D1Database,
  update: {
    audience_type: string;
    offering_id: string | null;
    tag_id: string | null;
  }
): Promise<Array<{ id: string; email: string }>> {
  if (update.audience_type === "offering") {
    if (!update.offering_id) return [];
    const { results } = await db
      .prepare(
        `SELECT DISTINCT c.id, c.email
         FROM contacts c
         INNER JOIN investor_profiles p ON p.contact_id = c.id
         INNER JOIN holdings h ON h.profile_id = p.id
         WHERE h.offering_id = ?1
           AND h.status IN ('committed', 'active')
           AND c.email_opt_out = 0
           AND NOT EXISTS (
             SELECT 1 FROM email_unsubscribes eu
             WHERE eu.email = c.email AND eu.list_type = 'investor_updates'
           )`
      )
      .bind(update.offering_id)
      .all<{ id: string; email: string }>();
    return results;
  }

  if (update.audience_type === "tag") {
    if (!update.tag_id) return [];
    const { results } = await db
      .prepare(
        `SELECT DISTINCT c.id, c.email
         FROM contacts c
         INNER JOIN contact_tags ct ON ct.contact_id = c.id
         WHERE ct.tag_id = ?1
           AND c.email_opt_out = 0
           AND NOT EXISTS (
             SELECT 1 FROM email_unsubscribes eu
             WHERE eu.email = c.email AND eu.list_type = 'investor_updates'
           )`
      )
      .bind(update.tag_id)
      .all<{ id: string; email: string }>();
    return results;
  }

  // all_active: active_investor contacts OR contacts with at least one active/committed holding
  const { results } = await db
    .prepare(
      `SELECT DISTINCT c.id, c.email
       FROM contacts c
       LEFT JOIN investor_profiles p ON p.contact_id = c.id
       LEFT JOIN holdings h ON h.profile_id = p.id AND h.status IN ('committed', 'active')
       WHERE (c.status = 'active_investor' OR h.id IS NOT NULL)
         AND c.email_opt_out = 0
         AND NOT EXISTS (
           SELECT 1 FROM email_unsubscribes eu
           WHERE eu.email = c.email AND eu.list_type = 'investor_updates'
         )`
    )
    .all<{ id: string; email: string }>();
  return results;
}

export function createUpdateRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get("/", enforceManifestPolicy("GET /api/updates"), async (c) => {
    const db = primaryDb(c.env.DB);
    const [updatesRes, firmRow, attachRes] = await Promise.all([
      db
        .prepare(
          `SELECT
             u.*, o.name AS offering_name, t.name AS tag_name,
             (SELECT COUNT(*) FROM email_deliveries d WHERE d.update_id = u.id) AS total_deliveries,
             (SELECT COUNT(*) FROM email_deliveries d WHERE d.update_id = u.id AND d.status = 'sent') AS sent_count,
             (SELECT COUNT(*) FROM email_deliveries d WHERE d.update_id = u.id AND d.status = 'queued') AS queued_count,
             (SELECT COUNT(*) FROM email_deliveries d WHERE d.update_id = u.id AND d.status = 'deferred') AS deferred_count,
             (SELECT COUNT(*) FROM email_deliveries d WHERE d.update_id = u.id AND d.status = 'suppressed') AS suppressed_count,
             (SELECT COUNT(*) FROM email_deliveries d WHERE d.update_id = u.id AND d.status = 'permanently_failed') AS failed_count
           FROM investor_updates u
           LEFT JOIN offerings o ON o.id = u.offering_id
           LEFT JOIN tags t ON t.id = u.tag_id
           ORDER BY u.created_at DESC LIMIT 100`
        )
        .all<{ id: string; [key: string]: unknown }>(),
      db
        .prepare(
          "SELECT sender_email, email_preview_off_confirmed, email_sender_degraded_at, email_sender_degraded_reason FROM firm_settings WHERE id = 'default'"
        )
        .first<{
          sender_email: string | null;
          email_preview_off_confirmed: number;
          email_sender_degraded_at: string | null;
          email_sender_degraded_reason: string | null;
        }>(),
      db
        .prepare(
          `SELECT ua.update_id, d.id, d.title, d.filename, d.content_type, d.plaintext_size_bytes
           FROM update_attachments ua
           INNER JOIN documents d ON d.id = ua.document_id
           WHERE d.soft_deleted_at IS NULL`
        )
        .all<{
          update_id: string;
          id: string;
          title: string;
          filename: string;
          content_type: string;
          plaintext_size_bytes: number;
        }>(),
    ]);

    const attachMap = new Map<string, Array<(typeof attachRes.results)[number]>>();
    for (const a of attachRes.results) {
      const arr = attachMap.get(a.update_id) ?? [];
      arr.push(a);
      attachMap.set(a.update_id, arr);
    }

    return c.json({
      updates: updatesRes.results.map((u) => ({
        ...u,
        attachments: attachMap.get(u.id) ?? [],
      })),
      emailHealth: {
        senderEmailConfigured: Boolean(firmRow?.sender_email),
        emailPreviewOffConfirmed: firmRow?.email_preview_off_confirmed === 1,
        degradedAt: firmRow?.email_sender_degraded_at ?? null,
        degradedReason: firmRow?.email_sender_degraded_reason ?? null,
      },
    });
  });

  router.post("/", enforceManifestPolicy("POST /api/updates"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createUpdateSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid investor update payload", details: parsed.error.flatten() }, 400);
    }

    if (parsed.data.audienceType === "offering" && !parsed.data.offeringId) {
      return c.json({ error: "offeringId is required when audienceType is 'offering'" }, 400);
    }
    if (parsed.data.audienceType === "tag" && !parsed.data.tagId) {
      return c.json({ error: "tagId is required when audienceType is 'tag'" }, 400);
    }

    const db = primaryDb(c.env.DB);
    if (parsed.data.offeringId) {
      const off = await db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(parsed.data.offeringId)
        .first<{ id: string }>();
      if (!off) return c.json({ error: "Specified offeringId does not exist" }, 404);
    }
    if (parsed.data.tagId) {
      const tag = await db
        .prepare("SELECT id FROM tags WHERE id = ?1")
        .bind(parsed.data.tagId)
        .first<{ id: string }>();
      if (!tag) return c.json({ error: "Specified tagId does not exist" }, 404);
    }

    const attachCheck = await validateAttachmentsNonTax(db, parsed.data.attachmentDocIds ?? []);
    if (!attachCheck.ok) {
      return c.json({ error: attachCheck.error }, 400);
    }

    // Strict HTML allowlist sanitization on save!
    const cleanHtml = sanitizeUpdateHtml(parsed.data.bodyHtml);
    const plainText = htmlToPlainText(cleanHtml);
    if (plainText.length === 0) {
      return c.json({ error: "Update body contains no allowed text content after sanitization" }, 400);
    }

    const updateId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "update.created",
      targetType: "investor_update",
      targetId: updateId,
      metadata: {
        audienceType: parsed.data.audienceType,
        offeringId: parsed.data.offeringId ?? null,
        tagId: parsed.data.tagId ?? null,
        includePerformanceSummary: Boolean(parsed.data.includePerformanceSummary),
        emailDeliveryMode: parsed.data.emailDeliveryMode ?? "notification_only",
        attachmentCount: attachCheck.ids.length,
      },
    });

    const statements: D1PreparedStatement[] = [
      db
        .prepare(
          `INSERT INTO investor_updates (
             id, title, subject, body_html, body_text, audience_type, offering_id, tag_id,
             include_performance_summary, email_delivery_mode, status, created_by_user_id,
             created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'draft', ?11, ?12, ?12)`
        )
        .bind(
          updateId,
          parsed.data.title,
          parsed.data.subject,
          cleanHtml,
          plainText,
          parsed.data.audienceType,
          parsed.data.audienceType === "offering" ? (parsed.data.offeringId ?? null) : null,
          parsed.data.audienceType === "tag" ? (parsed.data.tagId ?? null) : null,
          parsed.data.includePerformanceSummary ? 1 : 0,
          parsed.data.emailDeliveryMode ?? "notification_only",
          principal.userId,
          nowIso
        ),
    ];

    for (const docId of attachCheck.ids) {
      statements.push(
        db
          .prepare(
            "INSERT OR IGNORE INTO update_attachments (update_id, document_id, created_at) VALUES (?1, ?2, ?3)"
          )
          .bind(updateId, docId, nowIso)
      );
    }

    await db.batch(statements);
    return c.json({ ok: true, id: updateId, bodyHtml: cleanHtml }, 201);
  });

  router.patch("/:id", enforceManifestPolicy("PATCH /api/updates/:id"), async (c) => {
    const principal = c.get("principal")!;
    const updateId = c.req.param("id");
    const parsed = updateDraftSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid update draft payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare("SELECT id, status, audience_type, offering_id, tag_id FROM investor_updates WHERE id = ?1")
      .bind(updateId)
      .first<{
        id: string;
        status: string;
        audience_type: string;
        offering_id: string | null;
        tag_id: string | null;
      }>();
    if (!existing) return c.json({ error: "Update not found" }, 404);
    if (existing.status !== "draft") {
      return c.json({ error: "Only draft updates can be edited" }, 409);
    }

    const nextAudience = parsed.data.audienceType ?? existing.audience_type;
    const nextOfferingId =
      parsed.data.offeringId !== undefined ? parsed.data.offeringId : existing.offering_id;
    const nextTagId = parsed.data.tagId !== undefined ? parsed.data.tagId : existing.tag_id;
    if (nextAudience === "offering" && !nextOfferingId) {
      return c.json({ error: "offeringId is required when audienceType is 'offering'" }, 400);
    }
    if (nextAudience === "tag" && !nextTagId) {
      return c.json({ error: "tagId is required when audienceType is 'tag'" }, 400);
    }
    if (parsed.data.offeringId) {
      const off = await db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(parsed.data.offeringId)
        .first<{ id: string }>();
      if (!off) return c.json({ error: "Specified offeringId does not exist" }, 404);
    }
    if (parsed.data.tagId) {
      const tag = await db
        .prepare("SELECT id FROM tags WHERE id = ?1")
        .bind(parsed.data.tagId)
        .first<{ id: string }>();
      if (!tag) return c.json({ error: "Specified tagId does not exist" }, 404);
    }

    let attachIds: string[] | undefined;
    if (parsed.data.attachmentDocIds !== undefined) {
      const check = await validateAttachmentsNonTax(db, parsed.data.attachmentDocIds);
      if (!check.ok) return c.json({ error: check.error }, 400);
      attachIds = check.ids;
    }

    const nowIso = new Date().toISOString();
    const sets: string[] = ["updated_at = ?1"];
    const binds: unknown[] = [nowIso];
    const addSet = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };

    if (parsed.data.title !== undefined) addSet("title", parsed.data.title);
    if (parsed.data.subject !== undefined) addSet("subject", parsed.data.subject);
    if (parsed.data.bodyHtml !== undefined) {
      const cleanHtml = sanitizeUpdateHtml(parsed.data.bodyHtml);
      const plainText = htmlToPlainText(cleanHtml);
      if (!plainText) {
        return c.json({ error: "Update body contains no allowed text after sanitization" }, 400);
      }
      addSet("body_html", cleanHtml);
      addSet("body_text", plainText);
    }
    if (parsed.data.audienceType !== undefined) {
      addSet("audience_type", parsed.data.audienceType);
      if (parsed.data.audienceType !== "offering") addSet("offering_id", null);
      if (parsed.data.audienceType !== "tag") addSet("tag_id", null);
    }
    if (parsed.data.offeringId !== undefined && nextAudience === "offering") {
      addSet("offering_id", parsed.data.offeringId);
    }
    if (parsed.data.tagId !== undefined && nextAudience === "tag") {
      addSet("tag_id", parsed.data.tagId);
    }
    if (parsed.data.includePerformanceSummary !== undefined) {
      addSet("include_performance_summary", parsed.data.includePerformanceSummary ? 1 : 0);
    }
    if (parsed.data.emailDeliveryMode !== undefined) {
      addSet("email_delivery_mode", parsed.data.emailDeliveryMode);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "update.updated",
      targetType: "investor_update",
      targetId: updateId,
      metadata: { fields: Object.keys(parsed.data) },
    });

    binds.push(updateId);
    const statements: D1PreparedStatement[] = [
      db
        .prepare(`UPDATE investor_updates SET ${sets.join(", ")} WHERE id = ?${binds.length} AND status = 'draft'`)
        .bind(...binds),
    ];
    // If audience fields changed on a draft (e.g. after an interrupted publish), clear any leftover queued rows.
    // Re-check status='draft' inside DELETE so a concurrent publish can never lose its queued deliveries.
    if (
      parsed.data.audienceType !== undefined ||
      parsed.data.offeringId !== undefined ||
      parsed.data.tagId !== undefined
    ) {
      statements.push(
        db
          .prepare(
            `DELETE FROM email_deliveries
             WHERE update_id = ?1
               AND status = 'queued'
               AND EXISTS (SELECT 1 FROM investor_updates WHERE id = ?1 AND status = 'draft')`
          )
          .bind(updateId)
      );
    }
    if (attachIds !== undefined) {
      statements.push(
        db
          .prepare(
            `DELETE FROM update_attachments
             WHERE update_id = ?1
               AND EXISTS (SELECT 1 FROM investor_updates WHERE id = ?1 AND status = 'draft')`
          )
          .bind(updateId)
      );
      for (const docId of attachIds) {
        statements.push(
          db
            .prepare(
              `INSERT OR IGNORE INTO update_attachments (update_id, document_id, created_at)
               SELECT ?1, ?2, ?3
               WHERE EXISTS (SELECT 1 FROM investor_updates WHERE id = ?1 AND status = 'draft')`
            )
            .bind(updateId, docId, nowIso)
        );
      }
    }

    await db.batch(statements);
    return c.json({ ok: true });
  });

  // Publish update & fan out IDs-only messages to EMAIL_QUEUE (idempotent, never sends PII on queue!)
  router.post("/:id/publish", enforceManifestPolicy("POST /api/updates/:id/publish"), async (c) => {
    const principal = c.get("principal")!;
    const updateId = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const update = await db
      .prepare(
        "SELECT id, status, audience_type, offering_id, tag_id FROM investor_updates WHERE id = ?1"
      )
      .bind(updateId)
      .first<{
        id: string;
        status: string;
        audience_type: string;
        offering_id: string | null;
        tag_id: string | null;
      }>();
    if (!update) return c.json({ error: "Update not found" }, 404);
    if (update.status !== "draft") {
      return c.json({ error: "Update has already been published" }, 409);
    }

    const recipients = await resolveUpdateAudienceContacts(db, update);
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "update.published",
      targetType: "investor_update",
      targetId: updateId,
      metadata: {
        audienceType: update.audience_type,
        queuedRecipients: recipients.length,
      },
    });

    // Insert deliveries idempotently BEFORE marking published so an interrupted publish can safely resume!
    // First prune any stale leftover queued rows for contacts no longer in the resolved audience.
    const recipientContactIds = new Set(recipients.map((r) => r.id));
    const { results: existingQueued } = await db
      .prepare(
        "SELECT id, contact_id FROM email_deliveries WHERE update_id = ?1 AND status = 'queued'"
      )
      .bind(updateId)
      .all<{ id: string; contact_id: string | null }>();
    const staleDeliveryIds = existingQueued
      .filter((row) => !row.contact_id || !recipientContactIds.has(row.contact_id))
      .map((row) => row.id);
    const BATCH_CHUNK = 80;
    for (let start = 0; start < staleDeliveryIds.length; start += BATCH_CHUNK) {
      const slice = staleDeliveryIds.slice(start, start + BATCH_CHUNK);
      const placeholders = slice.map((_, idx) => `?${idx + 1}`).join(", ");
      await db
        .prepare(
          `DELETE FROM email_deliveries WHERE status = 'queued' AND id IN (${placeholders})`
        )
        .bind(...slice)
        .run();
    }

    for (let start = 0; start < recipients.length; start += BATCH_CHUNK) {
      const slice = recipients.slice(start, start + BATCH_CHUNK);
      const stmts: D1PreparedStatement[] = [];
      for (const r of slice) {
        stmts.push(
          db
            .prepare(
              `INSERT OR IGNORE INTO email_deliveries (
                 id, update_id, contact_id, recipient_email, list_type, status, queued_at, updated_at
               ) VALUES (?1, ?2, ?3, ?4, 'investor_updates', 'queued', ?5, ?5)`
            )
            .bind(crypto.randomUUID(), updateId, r.id, r.email.toLowerCase(), nowIso)
        );
      }
      await db.batch(stmts);
    }

    const pubRes = await db
      .prepare(
        "UPDATE investor_updates SET status = 'published', published_at = ?1, published_by_user_id = ?2, updated_at = ?1 WHERE id = ?3 AND status = 'draft'"
      )
      .bind(nowIso, principal.userId, updateId)
      .run();
    if ((pubRes.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "Update was already published concurrently" }, 409);
    }

    // Query ALL queued deliveries for this update (both newly inserted AND pre-existing from any interrupted publish attempt).
    const { results: allQueuedRows } = await db
      .prepare("SELECT id FROM email_deliveries WHERE update_id = ?1 AND status = 'queued'")
      .bind(updateId)
      .all<{ id: string }>();
    const deliveryIds = allQueuedRows.map((r) => r.id);

    // Enqueue ONLY `{ deliveryId }` records in batches of 100 (Cloudflare Queues sendBatch limit = 100).
    // If sendBatch fails for a chunk, mark those deliveries `deferred` so Cron re-enqueues them cleanly.
    if (deliveryIds.length > 0 && c.env.EMAIL_QUEUE) {
      const QUEUE_CHUNK = 100;
      for (let start = 0; start < deliveryIds.length; start += QUEUE_CHUNK) {
        const chunk = deliveryIds.slice(start, start + QUEUE_CHUNK);
        try {
          await c.env.EMAIL_QUEUE.sendBatch(chunk.map((deliveryId) => ({ body: { deliveryId } })));
        } catch {
          const deferStmts = chunk.map((id) =>
            db
              .prepare(
                "UPDATE email_deliveries SET status = 'deferred', next_retry_at = ?1, last_error_code = 'QUEUE_ENQUEUE_DEFERRED', updated_at = ?1 WHERE id = ?2 AND status = 'queued'"
              )
              .bind(nowIso, id)
          );
          await db.batch(deferStmts);
        }
      }
    }

    return c.json({
      ok: true,
      updateId,
      queuedCount: deliveryIds.length,
    });
  });

  router.get(
    "/:id/deliveries",
    enforceManifestPolicy("GET /api/updates/:id/deliveries"),
    async (c) => {
      const updateId = c.req.param("id");
      const db = primaryDb(c.env.DB);
      const { results } = await db
        .prepare(
          `SELECT id, contact_id, recipient_email, status, attempts, last_error_code, last_error_message,
                  next_retry_at, queued_at, sent_at, updated_at
           FROM email_deliveries WHERE update_id = ?1
           ORDER BY updated_at DESC LIMIT 500`
        )
        .bind(updateId)
        .all();
      return c.json({ deliveries: results });
    }
  );

  return router;
}
