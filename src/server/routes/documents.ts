import { Hono } from "hono";
import { z } from "zod";
import {
  MAX_DOC_PLAINTEXT_SIZE,
  computeDocumentMetaMac,
  decryptDocumentStream,
  encryptDocumentForStorage,
  unwrapDocumentDek,
  verifyDocumentMetaMac,
  type KeyRing,
} from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { canPrincipalAccessDealRoom } from "@server/security/deal-room-access";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import {
  type AppVariables,
  allowedStepUpMethods,
  enforceManifestPolicy,
  hasValidStepUp,
} from "@server/security/policy";
import { getProfileAccessForPrincipal } from "@server/security/scopes";
import { isInternalSponsorRole, type AuthenticatedPrincipal } from "@server/security/sessions";

const GENERAL_DOC_CATEGORIES = [
  "update_attachment",
  "offering_memo",
  "operating_agreement",
  "quarterly_report",
  "general",
] as const;

const TAX_DOC_CATEGORIES = new Set(["tax_k1", "tax_other"]);

const ALLOWED_CONTENT_TYPES = new Set([
  "application/pdf",
  "image/png",
  "image/jpeg",
  "text/csv",
  "text/plain",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
]);

function sanitizeFilename(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? "document";
  const cleaned = base
    .replace(/[\x00-\x1f\x7f"\\;]/g, "_")
    .trim()
    .slice(0, 180);
  return cleaned || "document";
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

interface DocumentRow {
  id: string;
  r2_key: string;
  category: string;
  title: string;
  filename: string;
  content_type: string;
  plaintext_size_bytes: number;
  ciphertext_size_bytes: number;
  ciphertext_sha256: string;
  wrapped_dek: string;
  dek_key_version: number;
  meta_mac: string;
  meta_mac_key_version: number;
  profile_id: string | null;
  offering_id: string | null;
  tax_year: number | null;
  soft_deleted_at: string | null;
}

/**
 * Centralized document download authorization (Plan v5 §3E & Commit 5):
 * - Internal sponsors (`sponsor_admin | sponsor_member`) can access all non-deleted docs.
 * - Tax documents require fresh step-up verification for EVERY non-exempt principal (defense-in-depth).
 * - Non-sponsors can access ONLY if:
 *   1. `doc.profile_id` is accessible via `getProfileAccessForPrincipal` (`cpa_tax_only` is denied non-tax docs), OR
 *   2. `doc.offering_id` matches an active/committed holding owned/shared (`viewer`/`co_signer`) by this principal, OR
 *   3. `doc.id` is attached to a published `investor_update` visible to this principal.
 */
export async function canPrincipalDownloadDocument(
  db: D1DatabaseSession | D1Database,
  principal: AuthenticatedPrincipal,
  doc: DocumentRow
): Promise<boolean> {
  if (doc.soft_deleted_at !== null) {
    return false;
  }

  if (isInternalSponsorRole(principal.role)) {
    return true;
  }

  const isTax = TAX_DOC_CATEGORIES.has(doc.category);

  // 1. Profile-scoped document
  if (doc.profile_id) {
    const access = await getProfileAccessForPrincipal(db, principal, doc.profile_id);
    if (!access) return false;
    if (access === "cpa_tax_only" && !isTax) return false;
    return true;
  }

  // Tax docs MUST always be profile-scoped for non-sponsors
  if (isTax) {
    return false;
  }

  // 2. Offering-scoped document (non-tax): requires active/committed holding OR published deal room access!
  if (doc.offering_id) {
    const holdingMatch = await db
      .prepare(
        `SELECT h.id
         FROM holdings h
         INNER JOIN investor_profiles p ON p.id = h.profile_id
         INNER JOIN contacts c ON c.id = p.contact_id
         LEFT JOIN profile_shares ps
           ON ps.profile_id = p.id
           AND ps.shared_with_user_id = ?1
           AND ps.revoked_at IS NULL
           AND ps.permission IN ('viewer', 'co_signer')
         WHERE h.offering_id = ?2
           AND h.status IN ('committed', 'active')
           AND (c.user_id = ?1 OR ps.id IS NOT NULL)
         LIMIT 1`
      )
      .bind(principal.userId, doc.offering_id)
      .first<{ id: string }>();
    if (holdingMatch) {
      return true;
    }

    // Non-holders with deal-room access may ONLY download documents explicitly opted into `deal_room_documents`!
    const attachedToDealRoom = await db
      .prepare(
        "SELECT 1 AS ok FROM deal_room_documents WHERE offering_id = ?1 AND document_id = ?2 LIMIT 1"
      )
      .bind(doc.offering_id, doc.id)
      .first<{ ok: number }>();
    if (attachedToDealRoom?.ok === 1 && (await canPrincipalAccessDealRoom(db, principal, doc.offering_id))) {
      return true;
    }
  }

  // 3. Attached to a published investor_update visible to this principal
  const visibleUpdateAttach = await db
    .prepare(
      `SELECT u.id
       FROM update_attachments ua
       INNER JOIN investor_updates u ON u.id = ua.update_id
       WHERE ua.document_id = ?1
         AND u.status = 'published'
         AND (
           (u.audience_type = 'all_active' AND EXISTS (
             SELECT 1 FROM contacts c
             LEFT JOIN investor_profiles p ON p.contact_id = c.id
             LEFT JOIN holdings h ON h.profile_id = p.id AND h.status IN ('committed', 'active')
             WHERE c.user_id = ?2 AND (c.status = 'active_investor' OR h.id IS NOT NULL)
           ))
           OR (u.audience_type = 'offering' AND u.offering_id IS NOT NULL AND EXISTS (
             SELECT 1 FROM holdings h
             INNER JOIN investor_profiles p ON p.id = h.profile_id
             INNER JOIN contacts c ON c.id = p.contact_id
             LEFT JOIN profile_shares ps
               ON ps.profile_id = p.id
               AND ps.shared_with_user_id = ?2
               AND ps.revoked_at IS NULL
               AND ps.permission IN ('viewer', 'co_signer')
             WHERE h.offering_id = u.offering_id
               AND h.status IN ('committed', 'active')
               AND (c.user_id = ?2 OR ps.id IS NOT NULL)
           ))
           OR (u.audience_type = 'tag' AND u.tag_id IS NOT NULL AND EXISTS (
             SELECT 1 FROM contact_tags ct
             INNER JOIN contacts c ON c.id = ct.contact_id
             WHERE c.user_id = ?2 AND ct.tag_id = u.tag_id
           ))
         )
       LIMIT 1`
    )
    .bind(doc.id, principal.userId)
    .first<{ id: string }>();

  return Boolean(visibleUpdateAttach);
}

export function createDocumentRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get("/", enforceManifestPolicy("GET /api/documents"), async (c) => {
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const where: string[] = ["d.soft_deleted_at IS NULL"];
    const params: unknown[] = [];
    const bind = (val: unknown) => {
      params.push(val);
      return `?${params.length}`;
    };

    const offeringId = url.searchParams.get("offeringId")?.trim();
    if (offeringId) where.push(`d.offering_id = ${bind(offeringId)}`);
    const profileId = url.searchParams.get("profileId")?.trim();
    if (profileId) where.push(`d.profile_id = ${bind(profileId)}`);
    const category = url.searchParams.get("category")?.trim();
    if (category) where.push(`d.category = ${bind(category)}`);

    const { results } = await db
      .prepare(
        `SELECT
           d.id, d.category, d.title, d.filename, d.content_type,
           d.plaintext_size_bytes, d.profile_id, d.offering_id, d.tax_year,
           d.created_at, d.updated_at,
           o.name AS offering_name, p.profile_name
         FROM documents d
         LEFT JOIN offerings o ON o.id = d.offering_id
         LEFT JOIN investor_profiles p ON p.id = d.profile_id
         WHERE ${where.join(" AND ")}
         ORDER BY d.created_at DESC LIMIT 200`
      )
      .bind(...params)
      .all();

    return c.json({ documents: results });
  });

  // Single-shot streaming encrypted upload into private R2 via FixedLengthStream (50 MiB cap, CREE v1)
  router.post("/", enforceManifestPolicy("POST /api/documents"), async (c) => {
    const principal = c.get("principal")!;
    const contentTypeHeader = (c.req.header("Content-Type") ?? "").toLowerCase();
    if (!contentTypeHeader.startsWith("multipart/form-data")) {
      return c.json({ error: "Document upload requires multipart/form-data" }, 415);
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

    const fileField = formData.get("file");
    if (!fileField || typeof fileField === "string") {
      return c.json({ error: "Missing 'file' field in multipart upload" }, 400);
    }
    const file = fileField as unknown as File;

    const categoryRaw = String(formData.get("category") ?? "general").trim();
    if (!(GENERAL_DOC_CATEGORIES as readonly string[]).includes(categoryRaw)) {
      return c.json(
        {
          error:
            "Invalid category for general document upload (tax documents must use the dedicated Tax Center workflow)",
        },
        400
      );
    }

    const titleRaw = String(formData.get("title") ?? file.name ?? "Untitled Document").trim();
    if (titleRaw.length === 0 || titleRaw.length > 200) {
      return c.json({ error: "Document title must be 1..200 characters" }, 400);
    }

    const offeringIdRaw = String(formData.get("offeringId") ?? "").trim() || null;
    const profileIdRaw = String(formData.get("profileId") ?? "").trim() || null;
    if (offeringIdRaw && !z.string().uuid().safeParse(offeringIdRaw).success) {
      return c.json({ error: "Invalid offeringId UUID" }, 400);
    }
    if (profileIdRaw && !z.string().uuid().safeParse(profileIdRaw).success) {
      return c.json({ error: "Invalid profileId UUID" }, 400);
    }

    if (file.size > MAX_DOC_PLAINTEXT_SIZE) {
      return c.json({ error: "File exceeds maximum 50 MiB size limit" }, 413);
    }

    const mimeRaw = (file.type || "application/octet-stream").toLowerCase().split(";")[0]!.trim();
    const safeMime = ALLOWED_CONTENT_TYPES.has(mimeRaw) ? mimeRaw : "application/octet-stream";

    const db = primaryDb(c.env.DB);
    if (offeringIdRaw) {
      const off = await db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(offeringIdRaw)
        .first<{ id: string }>();
      if (!off) return c.json({ error: "Specified offeringId does not exist" }, 404);
    }
    if (profileIdRaw) {
      const prof = await db
        .prepare("SELECT id FROM investor_profiles WHERE id = ?1")
        .bind(profileIdRaw)
        .first<{ id: string }>();
      if (!prof) return c.json({ error: "Specified profileId does not exist" }, 404);
    }

    const ring = await resolveUsableKeyRing(c.env);
    if (!ring) {
      return c.json({ error: "Encryption key unavailable" }, 503);
    }

    const docId = crypto.randomUUID();
    const r2Key = `enc/${docId}.cree`;
    const safeFilename = sanitizeFilename(file.name || `${titleRaw}.bin`);

    // Stream encrypt with FixedLengthStream (verifying actual byte count === file.size internally)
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
        { error: err instanceof Error ? err.message : "Encrypted document upload failed" },
        500
      );
    }

    const metaMac = await computeDocumentMetaMac(ring, {
      docId,
      profileId: profileIdRaw,
      category: categoryRaw,
      r2Key,
      wrappedDek: enc.wrappedDek,
    });

    try {
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "document.uploaded",
        targetType: "document",
        targetId: docId,
        metadata: {
          category: categoryRaw,
          offeringId: offeringIdRaw,
          profileId: profileIdRaw,
          plaintextSizeBytes: file.size,
          keyVersion: ring.activeVersion,
        },
      });

      const nowIso = new Date().toISOString();
      await db
        .prepare(
          `INSERT INTO documents (
             id, r2_key, category, title, filename, content_type,
             plaintext_size_bytes, ciphertext_size_bytes, ciphertext_sha256,
             wrapped_dek, dek_key_version, meta_mac, meta_mac_key_version,
             profile_id, offering_id, uploaded_by_user_id, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?11, ?13, ?14, ?15, ?16, ?16)`
        )
        .bind(
          docId,
          r2Key,
          categoryRaw,
          titleRaw,
          safeFilename,
          safeMime,
          file.size,
          enc.encryptedLength,
          ciphertextSha256,
          enc.wrappedDek,
          ring.activeVersion,
          metaMac,
          profileIdRaw,
          offeringIdRaw,
          principal.userId,
          nowIso
        )
        .run();
    } catch (err) {
      // Clean up R2 object on audit/D1 failure so no orphan ciphertext remains.
      await c.env.DOCS_BUCKET.delete(r2Key).catch(() => {});
      throw err;
    }

    return c.json(
      {
        ok: true,
        id: docId,
        title: titleRaw,
        filename: safeFilename,
        category: categoryRaw,
        contentType: safeMime,
        plaintextSizeBytes: file.size,
      },
      201
    );
  });

  // Streaming decrypted download with meta_mac verification, ciphertext SHA-256 check, Content-Disposition: attachment, and audit log
  router.get("/:id/download", enforceManifestPolicy("GET /api/documents/:id/download"), async (c) => {
    const principal = c.get("principal")!;
    const docId = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const doc = await db
      .prepare(
        `SELECT
           id, r2_key, category, title, filename, content_type,
           plaintext_size_bytes, ciphertext_size_bytes, ciphertext_sha256,
           wrapped_dek, dek_key_version, meta_mac, meta_mac_key_version,
           profile_id, offering_id, tax_year, soft_deleted_at
         FROM documents WHERE id = ?1`
      )
      .bind(docId)
      .first<DocumentRow>();

    if (!doc || doc.soft_deleted_at !== null) {
      return c.json({ error: "Document not found" }, 404);
    }

    const authorized = await canPrincipalDownloadDocument(db, principal, doc);
    if (!authorized) {
      return c.json({ error: "Forbidden" }, 403);
    }

    // Defense-in-depth: tax documents ALWAYS require fresh step-up verification!
    if (TAX_DOC_CATEGORIES.has(doc.category) && !hasValidStepUp(principal)) {
      return c.json(
        {
          error: "Recent step-up verification required to download tax documents",
          code: "STEP_UP_REQUIRED",
          allowedMethods: allowedStepUpMethods(principal),
        },
        403
      );
    }

    const ring = await resolveUsableKeyRing(c.env);
    if (!ring) {
      return c.json({ error: "Encryption key unavailable" }, 503);
    }

    // Verify metadata MAC BEFORE touching R2 (detects DB tampering / profile re-assignment!)
    const macOk = await verifyDocumentMetaMac(ring, {
      docId: doc.id,
      profileId: doc.profile_id,
      category: doc.category,
      r2Key: doc.r2_key,
      wrappedDek: doc.wrapped_dek,
      mac: doc.meta_mac,
    });
    if (!macOk) {
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "document.integrity_failed",
        targetType: "document",
        targetId: doc.id,
        metadata: { reason: "meta_mac_mismatch" },
      }).catch(() => {});
      return c.json({ error: "Document metadata integrity check failed" }, 500);
    }

    const r2Obj = await c.env.DOCS_BUCKET.get(doc.r2_key);
    if (!r2Obj || !r2Obj.body) {
      return c.json({ error: "Encrypted document object missing from storage" }, 404);
    }

    const dekRaw = await unwrapDocumentDek(ring, {
      docId: doc.id,
      wrappedDek: doc.wrapped_dek,
    });

    // Audit download BEFORE returning decrypted plaintext stream
    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "document.downloaded",
      targetType: "document",
      targetId: doc.id,
      metadata: {
        category: doc.category,
        profileId: doc.profile_id,
        offeringId: doc.offering_id,
      },
    });

    let plaintextStream: ReadableStream<Uint8Array>;
    try {
      plaintextStream = decryptDocumentStream(r2Obj.body, {
        docId: doc.id,
        dekRaw,
        expectedCiphertextSha256Hex: doc.ciphertext_sha256,
      });
    } finally {
      dekRaw.fill(0);
    }

    const safeName = sanitizeFilename(doc.filename);
    const asciiFallback = safeName.replace(/[^\x20-\x7e]/g, "_");
    const encodedUtf8 = encodeURIComponent(safeName);
    return new Response(plaintextStream, {
      status: 200,
      headers: {
        "Content-Type": doc.content_type || "application/octet-stream",
        "Content-Length": String(doc.plaintext_size_bytes),
        "Content-Disposition": `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
    });
  });

  router.delete("/:id", enforceManifestPolicy("DELETE /api/documents/:id"), async (c) => {
    const principal = c.get("principal")!;
    const docId = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const existing = await db
      .prepare("SELECT id, category FROM documents WHERE id = ?1 AND soft_deleted_at IS NULL")
      .bind(docId)
      .first<{ id: string; category: string }>();
    if (!existing) {
      return c.json({ error: "Document not found" }, 404);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "document.soft_deleted",
      targetType: "document",
      targetId: docId,
      metadata: { category: existing.category },
    });

    const nowIso = new Date().toISOString();
    await db
      .prepare("UPDATE documents SET soft_deleted_at = ?1, updated_at = ?1 WHERE id = ?2")
      .bind(nowIso, docId)
      .run();

    return c.json({ ok: true });
  });

  return router;
}
