import {
  decryptDocumentStream,
  unwrapDocumentDek,
  verifyDocumentMetaMac,
  type KeyRing,
} from "@server/crypto";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { isInternalSponsorRole, type AuthenticatedPrincipal } from "@server/security/sessions";

export const ALLOWED_GALLERY_IMAGE_TYPES = new Set(["image/png", "image/jpeg"]);
const TAX_CATEGORIES = new Set(["tax_k1", "tax_other"]);

export interface GalleryDocRow {
  id: string;
  r2_key: string;
  category: string;
  filename: string;
  content_type: string;
  plaintext_size_bytes: number;
  ciphertext_size_bytes: number;
  ciphertext_sha256: string;
  wrapped_dek: string;
  meta_mac: string;
  profile_id: string | null;
  offering_id: string | null;
  tax_year: number | null;
  soft_deleted_at: string | null;
}

export async function resolveDealRoomKeyRing(env: Env): Promise<KeyRing | null> {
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

/**
 * Centralized Deal Room authorization guard (Commit 8):
 * - Internal sponsors (`sponsor_admin | sponsor_member`) can access all deal rooms (draft & published).
 * - Non-sponsors can ONLY access published (`dr.is_published = 1`) deal rooms, and:
 *   - For `public_506c` (ONLY when `offerings.offering_rule = '506c'`!): any authenticated user may view.
 *   - For `private_506b`: requires AT LEAST ONE of:
 *     1. Explicit `deal_room_access` contact grant matching the user's non-archived `contacts` row, OR
 *     2. Explicit `deal_room_access` tag grant matching a tag on the user's non-archived `contacts` row, OR
 *     3. Existing active/committed `holdings` in `offeringId` owned or `viewer`/`co_signer`-shared with this user.
 *   - `cpa_tax_only` shares NEVER grant deal room access!
 */
export async function canPrincipalAccessDealRoom(
  db: D1DatabaseSession | D1Database,
  principal: AuthenticatedPrincipal,
  offeringId: string
): Promise<boolean> {
  const room = await db
    .prepare(
      `SELECT dr.offering_id, dr.visibility, dr.is_published, o.offering_rule
       FROM deal_rooms dr
       INNER JOIN offerings o ON o.id = dr.offering_id
       WHERE dr.offering_id = ?1`
    )
    .bind(offeringId)
    .first<{
      offering_id: string;
      visibility: string;
      is_published: number;
      offering_rule: string;
    }>();

  if (!room) return false;
  if (isInternalSponsorRole(principal.role)) return true;
  if (room.is_published !== 1) return false;

  if (room.visibility === "public_506c" && room.offering_rule === "506c") {
    return true;
  }

  // Strictly private_506b (or mismatched offering_rule fails closed into private_506b gating!)
  const grant = await db
    .prepare(
      `SELECT 1 AS ok
       WHERE EXISTS (
         SELECT 1 FROM deal_room_access dra
         INNER JOIN contacts c ON c.id = dra.contact_id
         WHERE dra.offering_id = ?1
           AND c.user_id = ?2
           AND c.status != 'archived'
       )
       OR EXISTS (
         SELECT 1 FROM deal_room_access dra
         INNER JOIN contact_tags ct ON ct.tag_id = dra.tag_id
         INNER JOIN contacts c ON c.id = ct.contact_id
         WHERE dra.offering_id = ?1
           AND c.user_id = ?2
           AND c.status != 'archived'
       )
       OR EXISTS (
         SELECT 1 FROM holdings h
         INNER JOIN investor_profiles p ON p.id = h.profile_id
         INNER JOIN contacts c ON c.id = p.contact_id
         LEFT JOIN profile_shares ps
           ON ps.profile_id = p.id
           AND ps.shared_with_user_id = ?2
           AND ps.revoked_at IS NULL
           AND ps.permission IN ('viewer', 'co_signer')
         WHERE h.offering_id = ?1
           AND h.status IN ('committed', 'active')
           AND (c.user_id = ?2 OR ps.id IS NOT NULL)
       )`
    )
    .bind(offeringId, principal.userId)
    .first<{ ok: number }>();

  return grant?.ok === 1;
}

/**
 * Decrypts and streams a strict raster gallery image (`image/png` | `image/jpeg`) from private R2 `DOCS_BUCKET`
 * after verifying the metadata MAC (`m1.k{N}:`) and confirming non-tax, non-profile-scoped invariants.
 */
export async function streamDecryptedGalleryImage(
  env: Env,
  doc: GalleryDocRow
): Promise<Response> {
  if (
    doc.soft_deleted_at !== null ||
    doc.profile_id !== null ||
    TAX_CATEGORIES.has(doc.category) ||
    !ALLOWED_GALLERY_IMAGE_TYPES.has(doc.content_type)
  ) {
    return new Response(JSON.stringify({ error: "Gallery image not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  const ring = await resolveDealRoomKeyRing(env);
  if (!ring) {
    return new Response(JSON.stringify({ error: "Encryption key unavailable" }), {
      status: 503,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  const macValid = await verifyDocumentMetaMac(ring, {
    docId: doc.id,
    profileId: doc.profile_id,
    category: doc.category,
    r2Key: doc.r2_key,
    wrappedDek: doc.wrapped_dek,
    mac: doc.meta_mac,
  });
  if (!macValid) {
    await appendAuditLog(env, {
      actorId: null,
      actorRole: "system",
      action: "document.integrity_failed",
      targetType: "document",
      targetId: doc.id,
      metadata: { reason: "gallery_meta_mac_mismatch", offeringId: doc.offering_id },
    }).catch(() => {});
    return new Response(JSON.stringify({ error: "Gallery image integrity verification failed" }), {
      status: 500,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  const r2Obj = await env.DOCS_BUCKET.get(doc.r2_key);
  if (!r2Obj || !r2Obj.body) {
    return new Response(JSON.stringify({ error: "Gallery image missing from storage" }), {
      status: 404,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }

  const dekRaw = await unwrapDocumentDek(ring, {
    docId: doc.id,
    wrappedDek: doc.wrapped_dek,
  });
  let plainStream: ReadableStream<Uint8Array>;
  try {
    plainStream = decryptDocumentStream(r2Obj.body, {
      docId: doc.id,
      dekRaw,
      expectedCiphertextSha256Hex: doc.ciphertext_sha256,
    });
  } finally {
    dekRaw.fill(0);
  }
  const safeName = doc.filename.replace(/[\x00-\x1f\x7f"\\;]/g, "_").slice(0, 120) || "image";

  return new Response(plainStream, {
    status: 200,
    headers: {
      "Content-Type": doc.content_type,
      "Content-Disposition": `inline; filename="${safeName}"`,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'",
      "Cache-Control": "no-store",
    },
  });
}
