import { Hono } from "hono";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { sanitizeUpdateHtml } from "@server/security/html-sanitize";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { holdingsForPrincipal } from "@server/security/scopes";
import { isInternalSponsorRole } from "@server/security/sessions";

export function createPortalRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // Minimal LP Portal: published investor updates strictly scoped to this investor's visible audience!
  router.get("/updates", enforceManifestPolicy("GET /api/portal/updates"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);

    let updateRows: Array<{
      id: string;
      title: string;
      subject: string;
      body_html: string;
      audience_type: string;
      offering_id: string | null;
      offering_name: string | null;
      include_performance_summary: number;
      published_at: string | null;
    }>;

    if (isInternalSponsorRole(principal.role)) {
      const res = await db
        .prepare(
          `SELECT u.id, u.title, u.subject, u.body_html, u.audience_type, u.offering_id,
                  o.name AS offering_name, u.include_performance_summary, u.published_at
           FROM investor_updates u
           LEFT JOIN offerings o ON o.id = u.offering_id
           WHERE u.status = 'published'
           ORDER BY u.published_at DESC LIMIT 100`
        )
        .all<(typeof updateRows)[number]>();
      updateRows = res.results;
    } else {
      const res = await db
        .prepare(
          `SELECT DISTINCT u.id, u.title, u.subject, u.body_html, u.audience_type, u.offering_id,
                  o.name AS offering_name, u.include_performance_summary, u.published_at
           FROM investor_updates u
           LEFT JOIN offerings o ON o.id = u.offering_id
           WHERE u.status = 'published'
             AND (
               (u.audience_type = 'all_active' AND EXISTS (
                 SELECT 1 FROM contacts c
                 LEFT JOIN investor_profiles p ON p.contact_id = c.id
                 LEFT JOIN holdings h ON h.profile_id = p.id AND h.status IN ('committed', 'active')
                 WHERE c.user_id = ?1 AND (c.status = 'active_investor' OR h.id IS NOT NULL)
               ))
               OR (u.audience_type = 'offering' AND u.offering_id IS NOT NULL AND EXISTS (
                 SELECT 1 FROM holdings h
                 INNER JOIN investor_profiles p ON p.id = h.profile_id
                 INNER JOIN contacts c ON c.id = p.contact_id
                 LEFT JOIN profile_shares ps
                   ON ps.profile_id = p.id
                   AND ps.shared_with_user_id = ?1
                   AND ps.revoked_at IS NULL
                   AND ps.permission IN ('viewer', 'co_signer')
                 WHERE h.offering_id = u.offering_id
                   AND h.status IN ('committed', 'active')
                   AND (c.user_id = ?1 OR ps.id IS NOT NULL)
               ))
               OR (u.audience_type = 'tag' AND u.tag_id IS NOT NULL AND EXISTS (
                 SELECT 1 FROM contact_tags ct
                 INNER JOIN contacts c ON c.id = ct.contact_id
                 WHERE c.user_id = ?1 AND ct.tag_id = u.tag_id
               ))
             )
           ORDER BY u.published_at DESC LIMIT 100`
        )
        .bind(principal.userId)
        .all<(typeof updateRows)[number]>();
      updateRows = res.results;
    }

    const attachMap = new Map<
      string,
      Array<{
        id: string;
        title: string;
        filename: string;
        content_type: string;
        plaintext_size_bytes: number;
      }>
    >();

    if (updateRows.length > 0) {
      const IN_CHUNK = 80;
      for (let start = 0; start < updateRows.length; start += IN_CHUNK) {
        const slice = updateRows.slice(start, start + IN_CHUNK);
        const placeholders = slice.map((_, i) => `?${i + 1}`).join(", ");
        const { results: attaches } = await db
          .prepare(
            `SELECT ua.update_id, d.id, d.title, d.filename, d.content_type, d.plaintext_size_bytes
             FROM update_attachments ua
             INNER JOIN documents d ON d.id = ua.document_id
             WHERE ua.update_id IN (${placeholders})
               AND d.soft_deleted_at IS NULL
               AND d.category NOT IN ('tax_k1', 'tax_other')`
          )
          .bind(...slice.map((u) => u.id))
          .all<{
            update_id: string;
            id: string;
            title: string;
            filename: string;
            content_type: string;
            plaintext_size_bytes: number;
          }>();
        for (const a of attaches) {
          const arr = attachMap.get(a.update_id) ?? [];
          arr.push({
            id: a.id,
            title: a.title,
            filename: a.filename,
            content_type: a.content_type,
            plaintext_size_bytes: a.plaintext_size_bytes,
          });
          attachMap.set(a.update_id, arr);
        }
      }
    }

    const scopedHoldings = await holdingsForPrincipal(db, principal);

    return c.json({
      updates: updateRows.map((u) => {
        const matchingHoldings = u.offering_id
          ? scopedHoldings.filter((h) => h.offering_id === u.offering_id)
          : scopedHoldings;
        const performanceSummary =
          u.include_performance_summary === 1 && matchingHoldings.length > 0
            ? {
                committedCents: matchingHoldings.reduce((acc, h) => acc + h.committed_cents, 0),
                fundedCents: matchingHoldings.reduce((acc, h) => acc + h.funded_cents, 0),
                holdingCount: matchingHoldings.length,
              }
            : null;
        return {
          ...u,
          // Defensive re-sanitization on read/render (Plan v5 Commit 5)
          body_html: sanitizeUpdateHtml(u.body_html),
          attachments: attachMap.get(u.id) ?? [],
          performanceSummary,
        };
      }),
    });
  });

  // Minimal LP Portal: accessible non-deleted general documents (profile-scoped, offering-scoped, or attached to visible updates)
  router.get("/documents", enforceManifestPolicy("GET /api/portal/documents"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);

    if (isInternalSponsorRole(principal.role)) {
      const { results } = await db
        .prepare(
          `SELECT d.id, d.category, d.title, d.filename, d.content_type, d.plaintext_size_bytes,
                  d.offering_id, o.name AS offering_name, d.profile_id, d.created_at
           FROM documents d
           LEFT JOIN offerings o ON o.id = d.offering_id
           WHERE d.soft_deleted_at IS NULL AND d.category NOT IN ('tax_k1', 'tax_other')
           ORDER BY d.created_at DESC LIMIT 200`
        )
        .all();
      return c.json({ documents: results });
    }

    const { results } = await db
      .prepare(
        `SELECT DISTINCT d.id, d.category, d.title, d.filename, d.content_type, d.plaintext_size_bytes,
                d.offering_id, o.name AS offering_name, d.profile_id, d.created_at
         FROM documents d
         LEFT JOIN offerings o ON o.id = d.offering_id
         WHERE d.soft_deleted_at IS NULL
           AND d.category NOT IN ('tax_k1', 'tax_other')
           AND (
             (d.profile_id IS NOT NULL AND EXISTS (
               SELECT 1 FROM investor_profiles p
               INNER JOIN contacts c ON c.id = p.contact_id
               LEFT JOIN profile_shares ps
                 ON ps.profile_id = p.id
                 AND ps.shared_with_user_id = ?1
                 AND ps.revoked_at IS NULL
                 AND ps.permission IN ('viewer', 'co_signer')
               WHERE p.id = d.profile_id AND (c.user_id = ?1 OR ps.id IS NOT NULL)
             ))
             OR (d.profile_id IS NULL AND d.offering_id IS NOT NULL AND EXISTS (
               SELECT 1 FROM holdings h
               INNER JOIN investor_profiles p ON p.id = h.profile_id
               INNER JOIN contacts c ON c.id = p.contact_id
               LEFT JOIN profile_shares ps
                 ON ps.profile_id = p.id
                 AND ps.shared_with_user_id = ?1
                 AND ps.revoked_at IS NULL
                 AND ps.permission IN ('viewer', 'co_signer')
               WHERE h.offering_id = d.offering_id
                 AND h.status IN ('committed', 'active')
                 AND (c.user_id = ?1 OR ps.id IS NOT NULL)
             ))
             OR EXISTS (
               SELECT 1 FROM update_attachments ua
               INNER JOIN investor_updates u ON u.id = ua.update_id
               WHERE ua.document_id = d.id AND u.status = 'published'
                 AND (
                   (u.audience_type = 'all_active' AND EXISTS (
                     SELECT 1 FROM contacts c
                     LEFT JOIN investor_profiles p ON p.contact_id = c.id
                     LEFT JOIN holdings h ON h.profile_id = p.id AND h.status IN ('committed', 'active')
                     WHERE c.user_id = ?1 AND (c.status = 'active_investor' OR h.id IS NOT NULL)
                   ))
                   OR (u.audience_type = 'offering' AND u.offering_id IS NOT NULL AND EXISTS (
                     SELECT 1 FROM holdings h
                     INNER JOIN investor_profiles p ON p.id = h.profile_id
                     INNER JOIN contacts c ON c.id = p.contact_id
                     LEFT JOIN profile_shares ps
                       ON ps.profile_id = p.id
                       AND ps.shared_with_user_id = ?1
                       AND ps.revoked_at IS NULL
                       AND ps.permission IN ('viewer', 'co_signer')
                     WHERE h.offering_id = u.offering_id
                       AND h.status IN ('committed', 'active')
                       AND (c.user_id = ?1 OR ps.id IS NOT NULL)
                   ))
                   OR (u.audience_type = 'tag' AND u.tag_id IS NOT NULL AND EXISTS (
                     SELECT 1 FROM contact_tags ct
                     INNER JOIN contacts c ON c.id = ct.contact_id
                     WHERE c.user_id = ?1 AND ct.tag_id = u.tag_id
                   ))
                 )
             )
           )
         ORDER BY d.created_at DESC LIMIT 200`
      )
      .bind(principal.userId)
      .all();

    return c.json({ documents: results });
  });

  return router;
}
