import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { isValidCalendarDate } from "@server/security/csv";
import { sanitizeUpdateHtml } from "@server/security/html-sanitize";
import {
  type AppVariables,
  allowedStepUpMethods,
  enforceManifestPolicy,
  hasValidStepUp,
} from "@server/security/policy";
import { getProfileAccessForPrincipal, holdingsForPrincipal } from "@server/security/scopes";
import { isInternalSponsorRole } from "@server/security/sessions";

const createTaxRequestSchema = z.object({
  profileId: z.string().uuid(),
  offeringId: z.string().uuid().nullable().optional(),
  taxYear: z.number().int().min(2000).max(2100),
  documentType: z.enum(["tax_k1", "tax_other", "fmv_letter"]).default("tax_k1"),
  notes: z.string().trim().max(1000).nullable().optional(),
});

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

  // Investor Tax Center (Commit 6): lists tax documents across owned AND shared profiles (including `cpa_tax_only`!),
  // expected delivery dates for held offerings, open/past requests, and step-up readiness state.
  // NOTE: Actual file download (`GET /api/documents/:id/download`) strictly enforces fresh strongest-factor step-up!
  router.get("/tax-documents", enforceManifestPolicy("GET /api/portal/tax-documents"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);
    const isSponsor = isInternalSponsorRole(principal.role);

    const [{ results: accessibleProfiles }, { results: taxDocs }, { results: requests }] =
      await Promise.all([
        isSponsor
          ? db
              .prepare(
                `SELECT p.id, p.profile_name, p.legal_name, p.entity_type, p.tax_id_type, p.tax_id_last4,
                        'owner' AS access_level
                 FROM investor_profiles p
                 ORDER BY p.legal_name ASC LIMIT 200`
              )
              .all<{
                id: string;
                profile_name: string;
                legal_name: string;
                entity_type: string;
                tax_id_type: string | null;
                tax_id_last4: string | null;
                access_level: string;
              }>()
          : db
              .prepare(
                `SELECT DISTINCT p.id, p.profile_name, p.legal_name, p.entity_type, p.tax_id_type, p.tax_id_last4,
                        CASE WHEN c.user_id = ?1 THEN 'owner' ELSE ps.permission END AS access_level
                 FROM investor_profiles p
                 INNER JOIN contacts c ON c.id = p.contact_id
                 LEFT JOIN profile_shares ps
                   ON ps.profile_id = p.id
                   AND ps.shared_with_user_id = ?1
                   AND ps.revoked_at IS NULL
                 WHERE c.user_id = ?1 OR ps.id IS NOT NULL
                 ORDER BY p.legal_name ASC`
              )
              .bind(principal.userId)
              .all<{
                id: string;
                profile_name: string;
                legal_name: string;
                entity_type: string;
                tax_id_type: string | null;
                tax_id_last4: string | null;
                access_level: string;
              }>(),
        isSponsor
          ? db
              .prepare(
                `SELECT d.id, d.category, d.title, d.filename, d.content_type, d.plaintext_size_bytes,
                        d.tax_year, d.profile_id, p.profile_name, p.legal_name,
                        d.offering_id, o.name AS offering_name, d.created_at
                 FROM documents d
                 LEFT JOIN investor_profiles p ON p.id = d.profile_id
                 LEFT JOIN offerings o ON o.id = d.offering_id
                 WHERE d.soft_deleted_at IS NULL AND d.category IN ('tax_k1', 'tax_other')
                 ORDER BY d.tax_year DESC, d.created_at DESC LIMIT 200`
              )
              .all()
          : db
              .prepare(
                `SELECT DISTINCT d.id, d.category, d.title, d.filename, d.content_type, d.plaintext_size_bytes,
                        d.tax_year, d.profile_id, p.profile_name, p.legal_name,
                        d.offering_id, o.name AS offering_name, d.created_at
                 FROM documents d
                 INNER JOIN investor_profiles p ON p.id = d.profile_id
                 INNER JOIN contacts c ON c.id = p.contact_id
                 LEFT JOIN profile_shares ps
                   ON ps.profile_id = p.id
                   AND ps.shared_with_user_id = ?1
                   AND ps.revoked_at IS NULL
                 LEFT JOIN offerings o ON o.id = d.offering_id
                 WHERE d.soft_deleted_at IS NULL
                   AND d.category IN ('tax_k1', 'tax_other')
                   AND (c.user_id = ?1 OR ps.id IS NOT NULL)
                 ORDER BY d.tax_year DESC, d.created_at DESC LIMIT 200`
              )
              .bind(principal.userId)
              .all(),
        db
          .prepare(
            `SELECT r.id, r.profile_id, p.profile_name, r.offering_id, o.name AS offering_name,
                    r.tax_year, r.document_type, r.notes, r.status, r.resolution_note, r.created_at, r.resolved_at
             FROM tax_document_requests r
             INNER JOIN investor_profiles p ON p.id = r.profile_id
             LEFT JOIN offerings o ON o.id = r.offering_id
             WHERE r.requested_by_user_id = ?1
             ORDER BY r.created_at DESC LIMIT 50`
          )
          .bind(principal.userId)
          .all(),
      ]);

    // Expected K-1 delivery dates for offerings held by accessible profiles
    let expectations: Array<{
      offering_id: string;
      offering_name: string;
      tax_year: number;
      expected_delivery_date: string | null;
      status: string;
      notes: string | null;
    }> = [];

    if (accessibleProfiles.length > 0) {
      const profileIds = accessibleProfiles.map((p) => p.id);
      const holdingOfferingIds = new Set<string>();
      const CHUNK = 80;
      for (let start = 0; start < profileIds.length; start += CHUNK) {
        const slice = profileIds.slice(start, start + CHUNK);
        const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
        const { results: hRows } = await db
          .prepare(
            `SELECT DISTINCT offering_id FROM holdings
             WHERE profile_id IN (${ph}) AND status IN ('committed', 'active', 'redeemed', 'transferred')`
          )
          .bind(...slice)
          .all<{ offering_id: string }>();
        for (const row of hRows) holdingOfferingIds.add(row.offering_id);
      }

      const offIds = Array.from(holdingOfferingIds);
      for (let start = 0; start < offIds.length; start += CHUNK) {
        const slice = offIds.slice(start, start + CHUNK);
        const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
        const { results: expRows } = await db
          .prepare(
            `SELECT e.offering_id, o.name AS offering_name, e.tax_year,
                    e.expected_delivery_date, e.status, e.notes
             FROM tax_expectations e
             INNER JOIN offerings o ON o.id = e.offering_id
             WHERE e.offering_id IN (${ph})
             ORDER BY e.tax_year DESC, o.name ASC`
          )
          .bind(...slice)
          .all<(typeof expectations)[number]>();
        expectations = expectations.concat(expRows);
      }
    }

    return c.json({
      stepUpValid: hasValidStepUp(principal),
      allowedStepUpMethods: allowedStepUpMethods(principal),
      profiles: accessibleProfiles,
      documents: taxDocs,
      expectations,
      requests,
    });
  });

  // Investor / CPA "Request Tax Documents" workflow
  router.post("/tax-requests", enforceManifestPolicy("POST /api/portal/tax-requests"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createTaxRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid tax document request payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const access = await getProfileAccessForPrincipal(db, principal, parsed.data.profileId);
    if (!access) {
      return c.json({ error: "Forbidden" }, 403);
    }

    if (parsed.data.offeringId) {
      // Verify the profile holds (or sponsor accesses) that offering to prevent offering enumeration
      const holdingCheck = await db
        .prepare("SELECT id FROM holdings WHERE profile_id = ?1 AND offering_id = ?2 LIMIT 1")
        .bind(parsed.data.profileId, parsed.data.offeringId)
        .first<{ id: string }>();
      if (!holdingCheck && !isInternalSponsorRole(principal.role)) {
        return c.json({ error: "Selected offering is not associated with this investor profile" }, 403);
      }
    }

    const requestId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "tax.request_created",
      targetType: "tax_document_request",
      targetId: requestId,
      metadata: {
        profileId: parsed.data.profileId,
        offeringId: parsed.data.offeringId ?? null,
        taxYear: parsed.data.taxYear,
        documentType: parsed.data.documentType,
      },
    });

    await db
      .prepare(
        `INSERT INTO tax_document_requests (
           id, requested_by_user_id, profile_id, offering_id, tax_year,
           document_type, notes, status, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', ?8, ?8)`
      )
      .bind(
        requestId,
        principal.userId,
        parsed.data.profileId,
        parsed.data.offeringId ?? null,
        parsed.data.taxYear,
        parsed.data.documentType,
        parsed.data.notes ?? null,
        nowIso
      )
      .run();

    return c.json({ ok: true, id: requestId }, 201);
  });

  // Printable Fair Market Value (FMV) Letter data for IRA custodians & CPAs (strictly masked TIN last-4 only!)
  router.get("/fmv-letter", enforceManifestPolicy("GET /api/portal/fmv-letter"), async (c) => {
    const principal = c.get("principal")!;
    const url = new URL(c.req.url);
    const profileId = url.searchParams.get("profileId")?.trim() ?? "";
    if (!z.string().uuid().safeParse(profileId).success) {
      return c.json({ error: "Valid profileId query parameter is required" }, 400);
    }

    const defaultAsOf = `${new Date().getUTCFullYear() - 1}-12-31`;
    const asOfDate = url.searchParams.get("asOfDate")?.trim() || defaultAsOf;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(asOfDate) || !isValidCalendarDate(asOfDate)) {
      return c.json({ error: "Invalid asOfDate (expected valid YYYY-MM-DD)" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const access = await getProfileAccessForPrincipal(db, principal, profileId);
    if (!access) {
      return c.json({ error: "Forbidden" }, 403);
    }

    const [firm, profile, { results: holdings }] = await Promise.all([
      db
        .prepare("SELECT firm_name, canonical_domain, sender_email FROM firm_settings WHERE id = 'default'")
        .first<{ firm_name: string | null; canonical_domain: string | null; sender_email: string | null }>(),
      db
        .prepare(
          `SELECT p.id, p.profile_name, p.legal_name, p.entity_type, p.tax_id_type, p.tax_id_last4,
                  c.full_name AS contact_name, c.email AS contact_email
           FROM investor_profiles p
           INNER JOIN contacts c ON c.id = p.contact_id
           WHERE p.id = ?1`
        )
        .bind(profileId)
        .first<{
          id: string;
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
          `SELECT h.id AS holding_id, h.offering_id, o.name AS offering_name, o.entity_name AS offering_entity_name,
                  h.committed_cents, h.funded_cents, h.status, h.invested_at, h.created_at,
                  COALESCE((
                    SELECT COUNT(*) FROM transactions t
                    WHERE t.holding_id = h.id AND t.status = 'posted'
                  ), 0) AS total_posted_tx_count,
                  COALESCE((
                    SELECT COUNT(*) FROM transactions t
                    WHERE t.holding_id = h.id AND t.status = 'posted' AND t.effective_date <= ?2
                  ), 0) AS posted_tx_as_of_count,
                  COALESCE((
                    SELECT SUM(t.funded_delta_cents) FROM transactions t
                    WHERE t.holding_id = h.id AND t.status = 'posted' AND t.effective_date <= ?2
                  ), 0) AS net_capital_as_of_cents
           FROM holdings h
           INNER JOIN offerings o ON o.id = h.offering_id
           WHERE h.profile_id = ?1 AND h.status IN ('committed', 'active', 'redeemed', 'transferred')
           ORDER BY o.name ASC`
        )
        .bind(profileId, asOfDate)
        .all<{
          holding_id: string;
          offering_id: string;
          offering_name: string;
          offering_entity_name: string | null;
          committed_cents: number;
          funded_cents: number;
          status: string;
          invested_at: string | null;
          created_at: string;
          total_posted_tx_count: number;
          posted_tx_as_of_count: number;
          net_capital_as_of_cents: number;
        }>(),
    ]);

    if (!profile) {
      return c.json({ error: "Profile not found" }, 404);
    }

    const isCpaTaxOnly = access === "cpa_tax_only";
    const maskedTaxId = profile.tax_id_last4
      ? profile.tax_id_type === "ein"
        ? `**-***${profile.tax_id_last4}`
        : `***-**-${profile.tax_id_last4}`
      : null;

    // B2: Compute exact historical FMV capital basis as of `asOfDate`:
    // - When a holding has posted ledger transactions, NEVER fall back to current `funded_cents`:
    //   * If zero transactions were posted on or before `asOfDate`, the holding was not yet funded as of `asOfDate` -> exclude.
    //   * Otherwise, net capital basis as of `asOfDate` is `Math.max(0, net_capital_as_of_cents)` (accurate even if fully returned later or exited after `asOfDate`!).
    // - Only fall back to `funded_cents` when the holding has zero posted ledger rows at all AND its start date <= `asOfDate` (and not exited).
    const positions = holdings
      .filter((h) => {
        if (h.total_posted_tx_count > 0) {
          return h.posted_tx_as_of_count > 0;
        }
        const startDate = (h.invested_at ?? h.created_at).slice(0, 10);
        return !["redeemed", "transferred"].includes(h.status) && startDate <= asOfDate;
      })
      .map((h) => {
        const estimatedFmvCents =
          h.total_posted_tx_count > 0
            ? Math.max(0, h.net_capital_as_of_cents)
            : Math.max(0, h.funded_cents);
        return {
          holdingId: h.holding_id,
          offeringId: h.offering_id,
          offeringName: h.offering_name,
          offeringEntityName: h.offering_entity_name,
          // Minimize non-tax fields for `cpa_tax_only` shares (NB2)
          committedCents: isCpaTaxOnly ? null : h.committed_cents,
          fundedCents: estimatedFmvCents,
          estimatedFmvCents,
          status: h.status,
        };
      });

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "tax.fmv_letter_viewed",
      targetType: "investor_profile",
      targetId: profile.id,
      metadata: { asOfDate, holdingCount: positions.length },
    });

    return c.json({
      letter: {
        generatedAt: new Date().toISOString(),
        asOfDate,
        firmName: firm?.firm_name ?? "CREInvestor Sponsor",
        canonicalDomain: firm?.canonical_domain ?? null,
        contactEmail: firm?.sender_email ?? null,
        profile: {
          id: profile.id,
          profileName: profile.profile_name,
          legalName: profile.legal_name,
          entityType: profile.entity_type,
          maskedTaxId,
          contactName: profile.contact_name,
        },
        positions,
        totalCommittedCents: isCpaTaxOnly
          ? null
          : positions.reduce((acc, p) => acc + (p.committedCents ?? 0), 0),
        totalFundedCents: positions.reduce((acc, p) => acc + p.fundedCents, 0),
        totalEstimatedFmvCents: positions.reduce((acc, p) => acc + p.estimatedFmvCents, 0),
        disclaimer:
          "This Fair Market Value (FMV) statement reflects recorded net capital basis as of the stated valuation date for informational and IRA custodian reporting purposes. It does not constitute an independent third-party appraisal or tax advice.",
      },
    });
  });

  return router;
}
