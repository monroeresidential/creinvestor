import { Hono } from "hono";
import { z } from "zod";
import {
  MAX_DOC_PLAINTEXT_SIZE,
  computeDocumentMetaMac,
  encryptDocumentForStorage,
  type KeyRing,
} from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { isValidCalendarDate } from "@server/security/csv";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import {
  containsTinLikeSequence,
  redactTinLikeText,
  sanitizeTaxFilename,
} from "@shared/k1-hints";

const TAX_CATEGORIES = ["tax_k1", "tax_other"] as const;
const ALLOWED_TAX_MIME_TYPES = new Set(["application/pdf", "image/png", "image/jpeg"]);

const noTinString = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .refine(
      (v) => !containsTinLikeSequence(v),
      "Full TINs or 5+ digit numeric sequences are prohibited in matching hints"
    );

const matchHintsSchema = z.object({
  hints: z
    .array(
      z.object({
        clientFileId: z.string().trim().min(1).max(120),
        filename: noTinString(260).optional(),
        taxIdLast4: z
          .string()
          .trim()
          .regex(/^\d{4}$/)
          .nullable()
          .optional(),
        entityNameHint: noTinString(200).nullable().optional(),
        offeringNameHint: noTinString(200).nullable().optional(),
        taxYearHint: z.number().int().min(2000).max(2100).nullable().optional(),
      })
    )
    .min(1)
    .max(100),
});

const upsertExpectationSchema = z.object({
  offeringId: z.string().uuid(),
  taxYear: z.number().int().min(2000).max(2100),
  expectedDeliveryDate: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .refine(isValidCalendarDate, "Invalid calendar date")
    .nullable()
    .optional(),
  status: z.enum(["pending", "in_progress", "ready", "delayed"]).optional(),
  notes: z.string().trim().max(1000).nullable().optional(),
});

const updateTaxRequestSchema = z.object({
  status: z.enum(["open", "fulfilled", "dismissed"]),
  resolutionNote: z.string().trim().max(1000).nullable().optional(),
});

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

const ENTITY_STOPWORDS = new Set([
  "llc",
  "lp",
  "llp",
  "inc",
  "corp",
  "trust",
  "ira",
  "holdings",
  "partners",
  "partnership",
  "capital",
  "group",
  "fund",
  "the",
  "of",
  "and",
  "for",
  "fbo",
  "rev",
  "revocable",
  "living",
  "family",
  "k1",
  "pdf",
  "schedule",
]);

function tokenizeName(raw: string | null | undefined): string[] {
  if (!raw) return [];
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .split(" ")
    .map((t) => t.trim())
    .filter((t) => t.length >= 2 && !ENTITY_STOPWORDS.has(t));
}

function tokenOverlapScore(hintTokens: string[], targetTokens: string[]): number {
  if (hintTokens.length === 0 || targetTokens.length === 0) return 0;
  const targetSet = new Set(targetTokens);
  let matched = 0;
  for (const t of new Set(hintTokens)) {
    if (targetSet.has(t)) {
      matched += 1;
    } else if (t.length >= 4 && targetTokens.some((tt) => tt.startsWith(t) || t.startsWith(tt))) {
      matched += 0.6;
    }
  }
  const denom = Math.max(new Set(hintTokens).size, targetSet.size);
  return Math.min(1, matched / denom);
}

async function enqueueTaxReadyNotification(
  db: D1DatabaseSession | D1Database,
  env: Env,
  options: {
    documentId: string;
    contactId: string;
    recipientEmail: string;
  }
): Promise<{ queued: boolean; deliveryId: string | null; reason?: string }> {
  const nowIso = new Date().toISOString();
  const normalizedEmail = options.recipientEmail.trim().toLowerCase();
  if (!normalizedEmail) {
    return { queued: false, deliveryId: null, reason: "Recipient contact has no email address" };
  }

  // Check if a notification already exists for (document_id, contact_id)
  const existing = await db
    .prepare(
      `SELECT id, status FROM email_deliveries
       WHERE document_id = ?1 AND contact_id = ?2
       ORDER BY updated_at DESC LIMIT 1`
    )
    .bind(options.documentId, options.contactId)
    .first<{ id: string; status: string }>();

  let deliveryId: string;
  if (existing) {
    if (existing.status === "sent" || existing.status === "queued" || existing.status === "sending") {
      return { queued: false, deliveryId: existing.id, reason: `Notification already ${existing.status}` };
    }
    // Re-queue previously failed/deferred notification cleanly
    deliveryId = existing.id;
    await db
      .prepare(
        `UPDATE email_deliveries
         SET status = 'queued', recipient_email = ?1, last_error_code = NULL,
             last_error_message = NULL, next_retry_at = NULL, queued_at = ?2, updated_at = ?2
         WHERE id = ?3`
      )
      .bind(normalizedEmail, nowIso, deliveryId)
      .run();
  } else {
    const newId = crypto.randomUUID();
    // Narrow conflict clause on the partial unique index so CHECK/NOT NULL errors are never hidden, while concurrent Notify double-clicks never 500.
    const insRes = await db
      .prepare(
        `INSERT INTO email_deliveries (
           id, update_id, document_id, notification_type, contact_id,
           recipient_email, list_type, status, queued_at, updated_at
         ) VALUES (?1, NULL, ?2, 'tax_k1_ready', ?3, ?4, 'tax_notifications', 'queued', ?5, ?5)
         ON CONFLICT(document_id, contact_id) WHERE document_id IS NOT NULL AND contact_id IS NOT NULL DO NOTHING`
      )
      .bind(newId, options.documentId, options.contactId, normalizedEmail, nowIso)
      .run();
    if ((insRes.meta?.changes ?? 0) !== 1) {
      const raced = await db
        .prepare(
          `SELECT id, status FROM email_deliveries
           WHERE document_id = ?1 AND contact_id = ?2
           ORDER BY updated_at DESC LIMIT 1`
        )
        .bind(options.documentId, options.contactId)
        .first<{ id: string; status: string }>();
      return {
        queued: false,
        deliveryId: raced?.id ?? null,
        reason: `Notification already ${raced?.status ?? "queued"}`,
      };
    }
    deliveryId = newId;
  }

  if (env.EMAIL_QUEUE) {
    try {
      // Queue payload strictly carries ONLY `{ deliveryId }` (zero PII, zero tax data!)
      await env.EMAIL_QUEUE.sendBatch([{ body: { deliveryId } }]);
    } catch {
      await db
        .prepare(
          `UPDATE email_deliveries
           SET status = 'deferred', next_retry_at = ?1, last_error_code = 'QUEUE_ENQUEUE_DEFERRED', updated_at = ?1
           WHERE id = ?2 AND status = 'queued'`
        )
        .bind(nowIso, deliveryId)
        .run();
    }
  }

  return { queued: true, deliveryId };
}

export function createTaxRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  /**
   * Candidate matcher for browser-extracted K-1 PDF hints (Plan v5 §3D & Commit 6).
   * - Server NEVER parses untrusted PDFs and NEVER stores a TIN blind index.
   * - Uses ONLY `tax_id_last4` + legal/profile/contact names + holdings to rank candidates.
   * - NEVER commits an upload; explicit human confirmation is mandatory in `POST /api/tax/documents`.
   */
  router.post(
    "/match-candidates",
    enforceManifestPolicy("POST /api/tax/match-candidates"),
    async (c) => {
      const parsed = matchHintsSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid tax matching hints payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [{ results: profiles }, { results: holdingRows }] = await Promise.all([
        db
          .prepare(
            `SELECT p.id, p.contact_id, p.profile_name, p.legal_name, p.entity_type,
                    p.tax_id_type, p.tax_id_last4, c.full_name AS contact_name, c.email AS contact_email
             FROM investor_profiles p
             INNER JOIN contacts c ON c.id = p.contact_id
             WHERE p.is_active = 1 AND c.status != 'archived'
             ORDER BY p.legal_name ASC`
          )
          .all<{
            id: string;
            contact_id: string;
            profile_name: string;
            legal_name: string;
            entity_type: string;
            tax_id_type: string | null;
            tax_id_last4: string | null;
            contact_name: string;
            contact_email: string;
          }>(),
        db
          .prepare(
            `SELECT h.profile_id, h.offering_id, o.name AS offering_name
             FROM holdings h
             INNER JOIN offerings o ON o.id = h.offering_id
             WHERE h.status IN ('committed', 'active', 'redeemed', 'transferred')`
          )
          .all<{ profile_id: string; offering_id: string; offering_name: string }>(),
      ]);

      const holdingsByProfile = new Map<
        string,
        Array<{ offeringId: string; offeringName: string }>
      >();
      for (const h of holdingRows) {
        const list = holdingsByProfile.get(h.profile_id) ?? [];
        if (!list.some((x) => x.offeringId === h.offering_id)) {
          list.push({ offeringId: h.offering_id, offeringName: h.offering_name });
        }
        holdingsByProfile.set(h.profile_id, list);
      }

      const preppedProfiles = profiles.map((p) => ({
        ...p,
        legalTokens: tokenizeName(p.legal_name),
        profileTokens: tokenizeName(p.profile_name),
        contactTokens: tokenizeName(p.contact_name),
        offerings: holdingsByProfile.get(p.id) ?? [],
      }));

      const matches = parsed.data.hints.map((hint) => {
        const nameHintTokens = tokenizeName(hint.entityNameHint);
        const filenameTokens = tokenizeName(hint.filename);
        const offeringHintTokens = tokenizeName(hint.offeringNameHint);
        const filenameDigitsMatch: string[] =
          hint.filename?.match(/(?<!\d)(\d{4})(?!\d)/g) ?? [];

        const scored = preppedProfiles
          .map((p) => {
            let score = 0;
            const reasons: string[] = [];

            if (hint.taxIdLast4 && p.tax_id_last4 && hint.taxIdLast4 === p.tax_id_last4) {
              score += 60;
              reasons.push(`TIN last-4 match (${p.tax_id_last4})`);
            } else if (
              !hint.taxIdLast4 &&
              p.tax_id_last4 &&
              filenameDigitsMatch.includes(p.tax_id_last4)
            ) {
              score += 25;
              reasons.push(`Filename contains last-4 (${p.tax_id_last4})`);
            }

            const legalOverlap = tokenOverlapScore(nameHintTokens, p.legalTokens);
            const profileOverlap = tokenOverlapScore(nameHintTokens, p.profileTokens);
            const contactOverlap = tokenOverlapScore(nameHintTokens, p.contactTokens);
            const bestNameOverlap = Math.max(legalOverlap, profileOverlap, contactOverlap);
            if (bestNameOverlap > 0) {
              const pts = Math.round(bestNameOverlap * 35);
              score += pts;
              if (pts >= 10) reasons.push(`Name match (${Math.round(bestNameOverlap * 100)}%)`);
            }

            const fnOverlap = Math.max(
              tokenOverlapScore(filenameTokens, p.legalTokens),
              tokenOverlapScore(filenameTokens, p.contactTokens)
            );
            if (fnOverlap > 0) {
              const pts = Math.round(fnOverlap * 15);
              score += pts;
              if (pts >= 5) reasons.push("Filename name match");
            }

            let suggestedOfferingId: string | null =
              p.offerings.length === 1 ? p.offerings[0]!.offeringId : null;
            if (offeringHintTokens.length > 0 && p.offerings.length > 0) {
              let bestOffScore = 0;
              for (const off of p.offerings) {
                const s = tokenOverlapScore(offeringHintTokens, tokenizeName(off.offeringName));
                if (s > bestOffScore) {
                  bestOffScore = s;
                  suggestedOfferingId = off.offeringId;
                }
              }
              if (bestOffScore >= 0.4) {
                score += 10;
                reasons.push("Offering holding match");
              }
            }

            return {
              profileId: p.id,
              profileName: p.profile_name,
              legalName: p.legal_name,
              entityType: p.entity_type,
              taxIdType: p.tax_id_type,
              taxIdLast4: p.tax_id_last4,
              contactName: p.contact_name,
              contactEmail: p.contact_email,
              confidenceScore: Math.min(100, score),
              matchReasons: reasons,
              suggestedOfferingId,
              holdingOfferings: p.offerings,
            };
          })
          .filter((cnd) => cnd.confidenceScore > 0)
          .sort((a, b) => b.confidenceScore - a.confidenceScore)
          .slice(0, 5);

        return {
          clientFileId: hint.clientFileId,
          taxYearHint: hint.taxYearHint ?? null,
          requiresHumanConfirmation: true,
          candidates: scored,
        };
      });

      return c.json({ matches });
    }
  );

  // List non-deleted tax documents with latest notification status
  router.get("/documents", enforceManifestPolicy("GET /api/tax/documents"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const where: string[] = [
      "d.soft_deleted_at IS NULL",
      "d.category IN ('tax_k1', 'tax_other')",
    ];
    const params: unknown[] = [];
    const bind = (val: unknown) => {
      params.push(val);
      return `?${params.length}`;
    };

    const taxYearRaw = url.searchParams.get("taxYear")?.trim();
    if (taxYearRaw && /^\d{4}$/.test(taxYearRaw)) {
      where.push(`d.tax_year = ${bind(Number(taxYearRaw))}`);
    }
    const offeringId = url.searchParams.get("offeringId")?.trim();
    if (offeringId) where.push(`d.offering_id = ${bind(offeringId)}`);
    const profileId = url.searchParams.get("profileId")?.trim();
    if (profileId) where.push(`d.profile_id = ${bind(profileId)}`);

    const { results } = await db
      .prepare(
        `SELECT
           d.id, d.category, d.title, d.filename, d.content_type,
           d.plaintext_size_bytes, d.profile_id, d.offering_id, d.tax_year,
           d.created_at, d.updated_at,
           p.profile_name, p.legal_name, p.tax_id_last4,
           c.id AS contact_id, c.full_name AS contact_name, c.email AS contact_email,
           o.name AS offering_name,
           (
             SELECT ed.status FROM email_deliveries ed
             WHERE ed.document_id = d.id
             ORDER BY ed.updated_at DESC LIMIT 1
           ) AS notification_status,
           (
             SELECT ed.sent_at FROM email_deliveries ed
             WHERE ed.document_id = d.id
             ORDER BY ed.updated_at DESC LIMIT 1
           ) AS notification_sent_at
         FROM documents d
         LEFT JOIN investor_profiles p ON p.id = d.profile_id
         LEFT JOIN contacts c ON c.id = p.contact_id
         LEFT JOIN offerings o ON o.id = d.offering_id
         WHERE ${where.join(" AND ")}
         ORDER BY d.tax_year DESC, d.created_at DESC
         LIMIT 500`
      )
      .bind(...params)
      .all();

    return c.json({ documents: results });
  });

  // Upload a human-confirmed encrypted K-1 or tax document into private R2 (`enc/{docId}.cree`)
  router.post("/documents", enforceManifestPolicy("POST /api/tax/documents"), async (c) => {
    const principal = c.get("principal")!;
    const contentTypeHeader = (c.req.header("Content-Type") ?? "").toLowerCase();
    if (!contentTypeHeader.startsWith("multipart/form-data")) {
      return c.json({ error: "Tax document upload requires multipart/form-data" }, 415);
    }

    const declaredLength = Number(c.req.header("Content-Length") ?? "0");
    if (Number.isFinite(declaredLength) && declaredLength > MAX_DOC_PLAINTEXT_SIZE + 2 * 1024 * 1024) {
      return c.json({ error: "Upload exceeds maximum 50 MiB document size" }, 413);
    }

    let formData: FormData;
    try {
      formData = await c.req.formData();
    } catch {
      return c.json({ error: "Malformed multipart/form-data upload" }, 400);
    }

    // Enforce mandatory human confirmation at the API boundary (Plan v5 §3D)
    const confirmedRaw = String(formData.get("confirmedByHuman") ?? "").trim().toLowerCase();
    if (confirmedRaw !== "true") {
      return c.json(
        {
          error:
            "Explicit human confirmation (confirmedByHuman=true) is required before assigning a tax document to an investor profile",
        },
        400
      );
    }

    const fileField = formData.get("file");
    if (!fileField || typeof fileField === "string") {
      return c.json({ error: "Missing 'file' field in multipart upload" }, 400);
    }
    const file = fileField as unknown as File;
    if (file.size > MAX_DOC_PLAINTEXT_SIZE) {
      return c.json({ error: "File exceeds maximum 50 MiB size limit" }, 413);
    }

    const categoryRaw = String(formData.get("category") ?? "tax_k1").trim();
    if (!(TAX_CATEGORIES as readonly string[]).includes(categoryRaw)) {
      return c.json({ error: "Tax document category must be 'tax_k1' or 'tax_other'" }, 400);
    }

    const profileIdRaw = String(formData.get("profileId") ?? "").trim();
    if (!z.string().uuid().safeParse(profileIdRaw).success) {
      return c.json({ error: "Valid profileId UUID is required for tax documents" }, 400);
    }

    const taxYearNum = Number(String(formData.get("taxYear") ?? "").trim());
    if (!Number.isInteger(taxYearNum) || taxYearNum < 2000 || taxYearNum > 2100) {
      return c.json({ error: "Valid taxYear (2000..2100) is required for tax documents" }, 400);
    }

    const offeringIdRaw = String(formData.get("offeringId") ?? "").trim() || null;
    if (offeringIdRaw && !z.string().uuid().safeParse(offeringIdRaw).success) {
      return c.json({ error: "Invalid offeringId UUID" }, 400);
    }

    const fulfillRequestId = String(formData.get("fulfillRequestId") ?? "").trim() || null;
    if (fulfillRequestId && !z.string().uuid().safeParse(fulfillRequestId).success) {
      return c.json({ error: "Invalid fulfillRequestId UUID" }, 400);
    }

    const notifyRaw = String(formData.get("notifyInvestor") ?? "true").trim().toLowerCase();
    const shouldNotify = notifyRaw !== "false" && notifyRaw !== "0";

    const mimeRaw = (file.type || "application/pdf").toLowerCase().split(";")[0]!.trim();
    if (!ALLOWED_TAX_MIME_TYPES.has(mimeRaw)) {
      return c.json({ error: "Tax documents must be PDF, PNG, or JPEG" }, 400);
    }
    if (categoryRaw === "tax_k1" && mimeRaw !== "application/pdf") {
      return c.json({ error: "Schedule K-1 uploads must be application/pdf" }, 400);
    }

    const defaultTitle = `${taxYearNum} ${categoryRaw === "tax_k1" ? "Schedule K-1" : "Tax Document"}`;
    const rawTitleInput = String(formData.get("title") ?? defaultTitle).trim() || defaultTitle;
    const titleRaw = redactTinLikeText(rawTitleInput) || defaultTitle;
    if (titleRaw.length > 200) {
      return c.json({ error: "Document title must be <= 200 characters" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const profile = await db
      .prepare(
        `SELECT p.id, p.contact_id, p.profile_name, c.email AS contact_email
         FROM investor_profiles p
         INNER JOIN contacts c ON c.id = p.contact_id
         WHERE p.id = ?1`
      )
      .bind(profileIdRaw)
      .first<{
        id: string;
        contact_id: string;
        profile_name: string;
        contact_email: string;
      }>();
    if (!profile) {
      return c.json({ error: "Specified investor profile does not exist" }, 404);
    }

    if (offeringIdRaw) {
      const off = await db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(offeringIdRaw)
        .first<{ id: string }>();
      if (!off) return c.json({ error: "Specified offeringId does not exist" }, 404);
    }

    const ring = await resolveUsableKeyRing(c.env);
    if (!ring) {
      return c.json({ error: "Encryption key unavailable" }, 503);
    }

    const docId = crypto.randomUUID();
    const r2Key = `enc/${docId}.cree`;
    // Redact any TIN-like digit sequences from filename BEFORE storing in D1 / Content-Disposition / backups (B1).
    const safeFilename = sanitizeTaxFilename(file.name || `${taxYearNum}-k1.pdf`);

    const enc = await encryptDocumentForStorage(ring, file.stream(), {
      docId,
      declaredPlaintextLength: file.size,
    });

    let ciphertextSha256: string;
    try {
      await c.env.DOCS_BUCKET.put(r2Key, enc.ciphertextStream, {
        httpMetadata: { contentType: "application/octet-stream" },
      });
      const digestResult = await enc.digestPromise;
      ciphertextSha256 = digestResult.ciphertextSha256Hex;
    } catch (err) {
      await c.env.DOCS_BUCKET.delete(r2Key).catch(() => {});
      return c.json(
        { error: err instanceof Error ? err.message : "Encrypted tax document upload failed" },
        500
      );
    }

    const nowIso = new Date().toISOString();
    try {
      const metaMac = await computeDocumentMetaMac(ring, {
        docId,
        profileId: profileIdRaw,
        category: categoryRaw,
        r2Key,
        wrappedDek: enc.wrappedDek,
      });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "tax.document_uploaded",
        targetType: "document",
        targetId: docId,
        metadata: {
          category: categoryRaw,
          profileId: profileIdRaw,
          offeringId: offeringIdRaw,
          taxYear: taxYearNum,
          plaintextSizeBytes: file.size,
          keyVersion: ring.activeVersion,
          confirmedByHuman: true,
        },
      });

      const stmts: D1PreparedStatement[] = [
        db
          .prepare(
            `INSERT INTO documents (
               id, r2_key, category, title, filename, content_type,
               plaintext_size_bytes, ciphertext_size_bytes, ciphertext_sha256,
               wrapped_dek, dek_key_version, meta_mac, meta_mac_key_version,
               profile_id, offering_id, tax_year, uploaded_by_user_id, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?11, ?13, ?14, ?15, ?16, ?17, ?17)`
          )
          .bind(
            docId,
            r2Key,
            categoryRaw,
            titleRaw,
            safeFilename,
            mimeRaw,
            file.size,
            enc.encryptedLength,
            ciphertextSha256,
            enc.wrappedDek,
            ring.activeVersion,
            metaMac,
            profileIdRaw,
            offeringIdRaw,
            taxYearNum,
            principal.userId,
            nowIso
          ),
      ];

      if (fulfillRequestId) {
        stmts.push(
          db
            .prepare(
              `UPDATE tax_document_requests
               SET status = 'fulfilled', resolved_by_user_id = ?1, resolved_at = ?2,
                   resolution_note = 'Fulfilled via Tax Center document upload', updated_at = ?2
               WHERE id = ?3 AND profile_id = ?4 AND status = 'open'`
            )
            .bind(principal.userId, nowIso, fulfillRequestId, profileIdRaw)
        );
      }

      await db.batch(stmts);
    } catch (err) {
      await c.env.DOCS_BUCKET.delete(r2Key).catch(() => {});
      throw err;
    }

    let notification: { queued: boolean; deliveryId: string | null; reason?: string } = {
      queued: false,
      deliveryId: null,
    };
    if (shouldNotify) {
      notification = await enqueueTaxReadyNotification(db, c.env, {
        documentId: docId,
        contactId: profile.contact_id,
        recipientEmail: profile.contact_email,
      });
    }

    return c.json(
      {
        ok: true,
        id: docId,
        category: categoryRaw,
        title: titleRaw,
        filename: safeFilename,
        taxYear: taxYearNum,
        profileId: profileIdRaw,
        offeringId: offeringIdRaw,
        notification,
      },
      201
    );
  });

  // Queue or retry a K-1 Ready notification for an existing tax document (IDs-only queue, never attaches file!)
  router.post(
    "/documents/:id/notify",
    enforceManifestPolicy("POST /api/tax/documents/:id/notify"),
    async (c) => {
      const principal = c.get("principal")!;
      const docId = c.req.param("id");
      const db = primaryDb(c.env.DB);

      const doc = await db
        .prepare(
          `SELECT d.id, d.category, d.tax_year, d.profile_id, d.soft_deleted_at,
                  p.contact_id, c.email AS contact_email
           FROM documents d
           INNER JOIN investor_profiles p ON p.id = d.profile_id
           INNER JOIN contacts c ON c.id = p.contact_id
           WHERE d.id = ?1 AND d.category IN ('tax_k1', 'tax_other')`
        )
        .bind(docId)
        .first<{
          id: string;
          category: string;
          tax_year: number | null;
          profile_id: string;
          soft_deleted_at: string | null;
          contact_id: string;
          contact_email: string;
        }>();

      if (!doc || doc.soft_deleted_at !== null) {
        return c.json({ error: "Tax document not found" }, 404);
      }

      const result = await enqueueTaxReadyNotification(db, c.env, {
        documentId: doc.id,
        contactId: doc.contact_id,
        recipientEmail: doc.contact_email,
      });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "tax.notification_queued",
        targetType: "document",
        targetId: doc.id,
        metadata: {
          queued: result.queued,
          deliveryId: result.deliveryId,
          reason: result.reason ?? null,
        },
      });

      return c.json({ ok: true, ...result });
    }
  );

  // Audited soft delete for tax documents (preserves locked R2 ciphertext for compliance retention!)
  router.delete(
    "/documents/:id",
    enforceManifestPolicy("DELETE /api/tax/documents/:id"),
    async (c) => {
      const principal = c.get("principal")!;
      const docId = c.req.param("id");
      const db = primaryDb(c.env.DB);

      const existing = await db
        .prepare(
          `SELECT id, category, profile_id, tax_year
           FROM documents
           WHERE id = ?1 AND category IN ('tax_k1', 'tax_other') AND soft_deleted_at IS NULL`
        )
        .bind(docId)
        .first<{ id: string; category: string; profile_id: string | null; tax_year: number | null }>();
      if (!existing) {
        return c.json({ error: "Tax document not found" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "tax.document_soft_deleted",
        targetType: "document",
        targetId: docId,
        metadata: {
          category: existing.category,
          profileId: existing.profile_id,
          taxYear: existing.tax_year,
        },
      });

      const nowIso = new Date().toISOString();
      await db
        .prepare("UPDATE documents SET soft_deleted_at = ?1, updated_at = ?1 WHERE id = ?2")
        .bind(nowIso, docId)
        .run();

      return c.json({ ok: true, softDeletedAt: nowIso });
    }
  );

  // Portfolio-wide K-1 delivery tracker for a tax year
  router.get("/tracker", enforceManifestPolicy("GET /api/tax/tracker"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const defaultYear = new Date().getUTCFullYear() - 1;
    const taxYearRaw = url.searchParams.get("taxYear")?.trim();
    const taxYear = taxYearRaw && /^\d{4}$/.test(taxYearRaw) ? Number(taxYearRaw) : defaultYear;
    const offeringIdFilter = url.searchParams.get("offeringId")?.trim() || null;

    const offeringWhere = offeringIdFilter ? "WHERE o.id = ?1" : "";
    const offeringBinds = offeringIdFilter ? [offeringIdFilter] : [];

    const [{ results: offerings }, { results: expectations }, { results: holdings }, { results: docs }] =
      await Promise.all([
        db
          .prepare(`SELECT o.id, o.name, o.status FROM offerings o ${offeringWhere} ORDER BY o.name ASC`)
          .bind(...offeringBinds)
          .all<{ id: string; name: string; status: string }>(),
        db
          .prepare(
            `SELECT id, offering_id, tax_year, expected_delivery_date, status, notes, updated_at
             FROM tax_expectations WHERE tax_year = ?1`
          )
          .bind(taxYear)
          .all<{
            id: string;
            offering_id: string;
            tax_year: number;
            expected_delivery_date: string | null;
            status: string;
            notes: string | null;
            updated_at: string;
          }>(),
        db
          .prepare(
            `SELECT h.id AS holding_id, h.offering_id, o.name AS offering_name,
                    h.profile_id, p.profile_name, p.legal_name, p.entity_type, p.tax_id_last4,
                    c.id AS contact_id, c.full_name AS contact_name, c.email AS contact_email
             FROM holdings h
             INNER JOIN offerings o ON o.id = h.offering_id
             INNER JOIN investor_profiles p ON p.id = h.profile_id
             INNER JOIN contacts c ON c.id = p.contact_id
             WHERE h.status IN ('committed', 'active', 'redeemed', 'transferred')
               ${offeringIdFilter ? "AND h.offering_id = ?1" : ""}
             ORDER BY o.name ASC, p.legal_name ASC`
          )
          .bind(...offeringBinds)
          .all<{
            holding_id: string;
            offering_id: string;
            offering_name: string;
            profile_id: string;
            profile_name: string;
            legal_name: string;
            entity_type: string;
            tax_id_last4: string | null;
            contact_id: string;
            contact_name: string;
            contact_email: string;
          }>(),
        db
          .prepare(
            `SELECT d.id, d.profile_id, d.offering_id, d.title, d.created_at,
                    (
                      SELECT ed.status FROM email_deliveries ed
                      WHERE ed.document_id = d.id
                      ORDER BY ed.updated_at DESC LIMIT 1
                    ) AS delivery_status,
                    (
                      SELECT ed.sent_at FROM email_deliveries ed
                      WHERE ed.document_id = d.id
                      ORDER BY ed.updated_at DESC LIMIT 1
                    ) AS delivery_sent_at
             FROM documents d
             WHERE d.soft_deleted_at IS NULL
               AND d.category = 'tax_k1'
               AND d.tax_year = ?1
             ORDER BY d.created_at DESC`
          )
          .bind(taxYear)
          .all<{
            id: string;
            profile_id: string | null;
            offering_id: string | null;
            title: string;
            created_at: string;
            delivery_status: string | null;
            delivery_sent_at: string | null;
          }>(),
      ]);

    const expByOffering = new Map(expectations.map((e) => [e.offering_id, e]));
    // Map latest K-1 doc by (profileId, offeringId) and fallback (profileId, null)
    const docByProfileOffering = new Map<string, (typeof docs)[number]>();
    for (const d of docs) {
      if (!d.profile_id) continue;
      const key = `${d.profile_id}:${d.offering_id ?? "*"}`;
      if (!docByProfileOffering.has(key)) {
        docByProfileOffering.set(key, d);
      }
    }

    const rows = holdings.map((h) => {
      const exp = expByOffering.get(h.offering_id) ?? null;
      const doc =
        docByProfileOffering.get(`${h.profile_id}:${h.offering_id}`) ??
        docByProfileOffering.get(`${h.profile_id}:*`) ??
        null;

      let k1Status: "notified" | "uploaded" | "expected" | "missing";
      if (doc && doc.delivery_status === "sent") {
        k1Status = "notified";
      } else if (doc) {
        k1Status = "uploaded";
      } else if (exp?.expected_delivery_date) {
        k1Status = "expected";
      } else {
        k1Status = "missing";
      }

      return {
        holdingId: h.holding_id,
        offeringId: h.offering_id,
        offeringName: h.offering_name,
        profileId: h.profile_id,
        profileName: h.profile_name,
        legalName: h.legal_name,
        entityType: h.entity_type,
        taxIdLast4: h.tax_id_last4,
        contactId: h.contact_id,
        contactName: h.contact_name,
        contactEmail: h.contact_email,
        k1Status,
        expectedDeliveryDate: exp?.expected_delivery_date ?? null,
        documentId: doc?.id ?? null,
        documentTitle: doc?.title ?? null,
        documentUploadedAt: doc?.created_at ?? null,
        deliveryStatus: doc?.delivery_status ?? null,
        deliverySentAt: doc?.delivery_sent_at ?? null,
      };
    });

    const offeringSummaries = offerings.map((off) => {
      const offRows = rows.filter((r) => r.offeringId === off.id);
      const exp = expByOffering.get(off.id) ?? null;
      return {
        offeringId: off.id,
        offeringName: off.name,
        offeringStatus: off.status,
        expectation: exp
          ? {
              expectedDeliveryDate: exp.expected_delivery_date,
              status: exp.status,
              notes: exp.notes,
              updatedAt: exp.updated_at,
            }
          : null,
        totalHoldings: offRows.length,
        notifiedCount: offRows.filter((r) => r.k1Status === "notified").length,
        uploadedCount: offRows.filter((r) => r.k1Status === "uploaded" || r.k1Status === "notified").length,
        missingCount: offRows.filter((r) => r.k1Status === "missing" || r.k1Status === "expected").length,
      };
    });

    return c.json({
      taxYear,
      offerings: offeringSummaries,
      rows,
    });
  });

  // Upsert expected K-1 delivery date/status per offering & tax year
  router.put("/expectations", enforceManifestPolicy("PUT /api/tax/expectations"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = upsertExpectationSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid tax expectation payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const off = await db
      .prepare("SELECT id FROM offerings WHERE id = ?1")
      .bind(parsed.data.offeringId)
      .first<{ id: string }>();
    if (!off) {
      return c.json({ error: "Offering not found" }, 404);
    }

    const nowIso = new Date().toISOString();
    const id = crypto.randomUUID();
    await db
      .prepare(
        `INSERT INTO tax_expectations (
           id, offering_id, tax_year, expected_delivery_date, status, notes,
           updated_by_user_id, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
         ON CONFLICT(offering_id, tax_year) DO UPDATE SET
           expected_delivery_date = excluded.expected_delivery_date,
           status = excluded.status,
           notes = excluded.notes,
           updated_by_user_id = excluded.updated_by_user_id,
           updated_at = excluded.updated_at`
      )
      .bind(
        id,
        parsed.data.offeringId,
        parsed.data.taxYear,
        parsed.data.expectedDeliveryDate ?? null,
        parsed.data.status ?? "pending",
        parsed.data.notes ?? null,
        principal.userId,
        nowIso
      )
      .run();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "tax.expectation_updated",
      targetType: "offering",
      targetId: parsed.data.offeringId,
      metadata: {
        taxYear: parsed.data.taxYear,
        expectedDeliveryDate: parsed.data.expectedDeliveryDate ?? null,
        status: parsed.data.status ?? "pending",
      },
    });

    return c.json({ ok: true });
  });

  // List investor "Request Tax Documents" submissions
  router.get("/requests", enforceManifestPolicy("GET /api/tax/requests"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const where: string[] = [];
    const params: unknown[] = [];
    const bind = (val: unknown) => {
      params.push(val);
      return `?${params.length}`;
    };

    const status = url.searchParams.get("status")?.trim();
    if (status && ["open", "fulfilled", "dismissed"].includes(status)) {
      where.push(`r.status = ${bind(status)}`);
    }
    const taxYear = url.searchParams.get("taxYear")?.trim();
    if (taxYear && /^\d{4}$/.test(taxYear)) {
      where.push(`r.tax_year = ${bind(Number(taxYear))}`);
    }

    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const { results } = await db
      .prepare(
        `SELECT r.id, r.profile_id, r.offering_id, r.tax_year, r.document_type,
                r.notes, r.status, r.resolution_note, r.resolved_at, r.created_at, r.updated_at,
                p.profile_name, p.legal_name, p.tax_id_last4,
                o.name AS offering_name,
                u.full_name AS requester_name, u.email AS requester_email
         FROM tax_document_requests r
         INNER JOIN investor_profiles p ON p.id = r.profile_id
         INNER JOIN users u ON u.id = r.requested_by_user_id
         LEFT JOIN offerings o ON o.id = r.offering_id
         ${whereSql}
         ORDER BY CASE r.status WHEN 'open' THEN 0 ELSE 1 END, r.created_at DESC
         LIMIT 200`
      )
      .bind(...params)
      .all();

    return c.json({ requests: results });
  });

  // Resolve or update an investor tax document request
  router.patch("/requests/:id", enforceManifestPolicy("PATCH /api/tax/requests/:id"), async (c) => {
    const principal = c.get("principal")!;
    const reqId = c.req.param("id");
    const parsed = updateTaxRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid request update payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare("SELECT id, profile_id, tax_year FROM tax_document_requests WHERE id = ?1")
      .bind(reqId)
      .first<{ id: string; profile_id: string; tax_year: number }>();
    if (!existing) {
      return c.json({ error: "Tax document request not found" }, 404);
    }

    const nowIso = new Date().toISOString();
    const resolvedAt = parsed.data.status === "open" ? null : nowIso;
    const resolvedBy = parsed.data.status === "open" ? null : principal.userId;

    await db
      .prepare(
        `UPDATE tax_document_requests
         SET status = ?1, resolution_note = ?2, resolved_by_user_id = ?3, resolved_at = ?4, updated_at = ?5
         WHERE id = ?6`
      )
      .bind(
        parsed.data.status,
        parsed.data.resolutionNote ?? null,
        resolvedBy,
        resolvedAt,
        nowIso,
        reqId
      )
      .run();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "tax.request_updated",
      targetType: "tax_document_request",
      targetId: reqId,
      metadata: {
        status: parsed.data.status,
        profileId: existing.profile_id,
        taxYear: existing.tax_year,
      },
    });

    return c.json({ ok: true });
  });

  return router;
}
