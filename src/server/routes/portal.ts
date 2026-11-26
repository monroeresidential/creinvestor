import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import {
  DEFAULT_BANK_COOLING_OFF_HOURS,
  evaluateBankAccountPayoutEligibility,
  evaluatePayoutAddressEligibility,
  evaluateProfilePayoutEligibility,
  sendPayoutAddressChangeFraudAlerts,
} from "@server/security/bank-controls";
import { formatCentsDecimal, isValidCalendarDate, serializeCsv } from "@server/security/csv";
import { sanitizeEmailHeaderText, sendDirectTransactionalEmail } from "@server/security/direct-email";
import { escapeHtmlText, sanitizeUpdateHtml } from "@server/security/html-sanitize";
import {
  type AppVariables,
  allowedStepUpMethods,
  enforceManifestPolicy,
  hasValidStepUp,
} from "@server/security/policy";
import { getProfileAccessForPrincipal, holdingsForPrincipal } from "@server/security/scopes";
import { isInternalSponsorRole } from "@server/security/sessions";
import { sha256Hex } from "@server/security/totp";

const createTaxRequestSchema = z.object({
  profileId: z.string().uuid(),
  offeringId: z.string().uuid().nullable().optional(),
  taxYear: z.number().int().min(2000).max(2100),
  documentType: z.enum(["tax_k1", "tax_other", "fmv_letter"]).default("tax_k1"),
  notes: z.string().trim().max(1000).nullable().optional(),
});

const updatePortalProfileSchema = z
  .object({
    addressLine1: z.string().trim().max(200).nullable().optional(),
    addressLine2: z.string().trim().max(200).nullable().optional(),
    city: z.string().trim().max(100).nullable().optional(),
    state: z.string().trim().max(60).nullable().optional(),
    postalCode: z.string().trim().max(30).nullable().optional(),
    country: z.string().trim().min(2).max(2).optional(),
    distributionPreference: z.enum(["ach", "wire", "check", "reinvest"]).optional(),
  })
  .strict();

const createSelfShareSchema = z.object({
  sharedWithEmail: z.string().trim().email().max(254),
  permission: z.enum(["viewer", "co_signer", "cpa_tax_only"]),
});

const contactSponsorSchema = z.object({
  subject: z.string().trim().min(2).max(180),
  message: z.string().trim().min(5).max(4000),
  offeringId: z.string().uuid().nullable().optional(),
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

  // ─────────────────────── Commit 7: Full Investor Portal Routes ───────────────────────

  // /app/my-investments: investor holdings & portfolio KPIs (excludes `cpa_tax_only` shares!)
  router.get("/investments", enforceManifestPolicy("GET /api/portal/investments"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);
    const holdings = await holdingsForPrincipal(db, principal);

    // Enrich with posted distribution totals per holding (chunked <= 80 for D1 parameter limits)
    const distByHolding = new Map<string, number>();
    const rocByHolding = new Map<string, number>();
    const CHUNK = 80;
    for (let i = 0; i < holdings.length; i += CHUNK) {
      const slice = holdings.slice(i, i + CHUNK);
      const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
      const { results: txTotals } = await db
        .prepare(
          `SELECT holding_id, tx_type, COALESCE(SUM(amount_cents), 0) AS total_cents
           FROM transactions
           WHERE holding_id IN (${ph}) AND status = 'posted'
             AND tx_type IN ('distribution', 'return_of_capital')
           GROUP BY holding_id, tx_type`
        )
        .bind(...slice.map((h) => h.id))
        .all<{ holding_id: string; tx_type: string; total_cents: number }>();
      for (const row of txTotals) {
        if (row.tx_type === "distribution") distByHolding.set(row.holding_id, row.total_cents);
        if (row.tx_type === "return_of_capital") rocByHolding.set(row.holding_id, row.total_cents);
      }
    }

    const enriched = holdings.map((h) => ({
      ...h,
      total_distributions_cents: distByHolding.get(h.id) ?? 0,
      total_roc_cents: rocByHolding.get(h.id) ?? 0,
    }));

    return c.json({
      summary: {
        activeHoldingCount: enriched.filter((h) => h.status === "active" || h.status === "committed").length,
        totalCommittedCents: enriched.reduce((acc, h) => acc + h.committed_cents, 0),
        totalFundedCents: enriched.reduce((acc, h) => acc + h.funded_cents, 0),
        totalDistributionsCents: enriched.reduce((acc, h) => acc + h.total_distributions_cents, 0),
      },
      investments: enriched,
    });
  });

  // /app/distribution-history: posted ledger transactions scoped to principal's non-CPA holdings
  async function loadScopedPortalTransactions(
    db: D1DatabaseSession | D1Database,
    principal: NonNullable<AppVariables["principal"]>,
    filters: { offeringId?: string | null; year?: number | null; txType?: string | null }
  ) {
    const holdings = await holdingsForPrincipal(db, principal);
    const allowedHoldingIds = holdings
      .filter((h) => !filters.offeringId || h.offering_id === filters.offeringId)
      .map((h) => h.id);

    if (allowedHoldingIds.length === 0) return [];

    const allRows: Array<{
      id: string;
      holding_id: string;
      offering_id: string;
      offering_name: string;
      profile_id: string;
      profile_name: string;
      tx_type: string;
      amount_cents: number;
      effective_date: string;
      status: string;
      reference: string | null;
      memo: string | null;
    }> = [];

    const CHUNK = 75;
    for (let i = 0; i < allowedHoldingIds.length; i += CHUNK) {
      const slice = allowedHoldingIds.slice(i, i + CHUNK);
      const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
      const binds: unknown[] = [...slice];
      const extra: string[] = [];
      if (filters.year) {
        binds.push(`${filters.year}-01-01`, `${filters.year}-12-31`);
        extra.push(`t.effective_date >= ?${binds.length - 1} AND t.effective_date <= ?${binds.length}`);
      }
      if (filters.txType) {
        binds.push(filters.txType);
        extra.push(`t.tx_type = ?${binds.length}`);
      }
      const extraSql = extra.length > 0 ? `AND ${extra.join(" AND ")}` : "";

      const { results } = await db
        .prepare(
          `SELECT t.id, t.holding_id, t.offering_id, o.name AS offering_name,
                  t.profile_id, p.profile_name, t.tx_type, t.amount_cents,
                  t.effective_date, t.status, t.reference, t.memo
           FROM transactions t
           INNER JOIN offerings o ON o.id = t.offering_id
           INNER JOIN investor_profiles p ON p.id = t.profile_id
           WHERE t.holding_id IN (${ph}) AND t.status = 'posted' ${extraSql}
           ORDER BY t.effective_date DESC, t.created_at DESC LIMIT 500`
        )
        .bind(...binds)
        .all<(typeof allRows)[number]>();
      allRows.push(...results);
    }

    return allRows.sort((a, b) => b.effective_date.localeCompare(a.effective_date)).slice(0, 500);
  }

  router.get("/distributions", enforceManifestPolicy("GET /api/portal/distributions"), async (c) => {
    const principal = c.get("principal")!;
    const url = new URL(c.req.url);
    const offeringId = url.searchParams.get("offeringId")?.trim() || null;
    const yearRaw = url.searchParams.get("year")?.trim();
    const year = yearRaw && /^\d{4}$/.test(yearRaw) ? Number(yearRaw) : null;
    const txType = url.searchParams.get("txType")?.trim() || null;

    const db = primaryDb(c.env.DB);
    const transactions = await loadScopedPortalTransactions(db, principal, {
      offeringId,
      year,
      txType,
    });

    return c.json({
      transactions,
      totalDistributionsCents: transactions
        .filter((t) => t.tx_type === "distribution")
        .reduce((acc, t) => acc + t.amount_cents, 0),
      totalContributionsCents: transactions
        .filter((t) => t.tx_type === "contribution")
        .reduce((acc, t) => acc + t.amount_cents, 0),
    });
  });

  // Formula-injection-safe CSV export of investor distribution history
  router.get(
    "/distributions/export.csv",
    enforceManifestPolicy("GET /api/portal/distributions/export.csv"),
    async (c) => {
      const principal = c.get("principal")!;
      const url = new URL(c.req.url);
      const offeringId = url.searchParams.get("offeringId")?.trim() || null;
      const yearRaw = url.searchParams.get("year")?.trim();
      const year = yearRaw && /^\d{4}$/.test(yearRaw) ? Number(yearRaw) : null;

      const db = primaryDb(c.env.DB);
      const transactions = await loadScopedPortalTransactions(db, principal, { offeringId, year });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "portal.distributions_exported_csv",
        targetType: "user",
        targetId: principal.userId,
        metadata: { rowCount: transactions.length, year },
      });

      const csv = serializeCsv(
        ["Effective Date", "Offering", "Profile", "Type", "Amount (USD)", "Reference", "Memo"],
        transactions.map((t) => [
          t.effective_date,
          t.offering_name,
          t.profile_name,
          t.tx_type,
          formatCentsDecimal(t.amount_cents),
          t.reference ?? "",
          t.memo ?? "",
        ])
      );

      return new Response(csv, {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="distribution-history.csv"',
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        },
      });
    }
  );

  // /app/investment-profile: accessible profiles (masked TIN last-4 only) + active bank summary
  router.get("/profiles", enforceManifestPolicy("GET /api/portal/profiles"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);
    const isSponsor = isInternalSponsorRole(principal.role);

    const { results: profileRows } = isSponsor
      ? await db
          .prepare(
            `SELECT p.id, p.profile_name, p.entity_type, p.legal_name, p.tax_id_type, p.tax_id_last4,
                    p.address_line1, p.address_line2, p.city, p.state, p.postal_code, p.country,
                    p.distribution_preference, p.payout_address_cooling_off_until, 'sponsor' AS access_level
             FROM investor_profiles p
             WHERE p.is_active = 1
             ORDER BY p.legal_name ASC LIMIT 100`
          )
          .all<{
            id: string;
            profile_name: string;
            entity_type: string;
            legal_name: string;
            tax_id_type: string | null;
            tax_id_last4: string | null;
            address_line1: string | null;
            address_line2: string | null;
            city: string | null;
            state: string | null;
            postal_code: string | null;
            country: string;
            distribution_preference: string;
            payout_address_cooling_off_until: string | null;
            access_level: string;
          }>()
      : await db
          .prepare(
            `SELECT DISTINCT p.id, p.profile_name, p.entity_type, p.legal_name, p.tax_id_type, p.tax_id_last4,
                    p.address_line1, p.address_line2, p.city, p.state, p.postal_code, p.country,
                    p.distribution_preference, p.payout_address_cooling_off_until,
                    CASE WHEN c.user_id = ?1 THEN 'owner' ELSE ps.permission END AS access_level
             FROM investor_profiles p
             INNER JOIN contacts c ON c.id = p.contact_id
             LEFT JOIN profile_shares ps
               ON ps.profile_id = p.id
               AND ps.shared_with_user_id = ?1
               AND ps.revoked_at IS NULL
             WHERE p.is_active = 1 AND (c.user_id = ?1 OR ps.id IS NOT NULL)
             ORDER BY p.legal_name ASC`
          )
          .bind(principal.userId)
          .all<{
            id: string;
            profile_name: string;
            entity_type: string;
            legal_name: string;
            tax_id_type: string | null;
            tax_id_last4: string | null;
            address_line1: string | null;
            address_line2: string | null;
            city: string | null;
            state: string | null;
            postal_code: string | null;
            country: string;
            distribution_preference: string;
            payout_address_cooling_off_until: string | null;
            access_level: string;
          }>();

    // Load active bank account summaries for non-cpa_tax_only profiles
    const bankByProfile = new Map<
      string,
      {
        id: string;
        bankName: string;
        accountHolderName: string;
        accountType: string;
        routingLast4: string;
        accountLast4: string;
        verifiedAt: string | null;
        coolingOffUntil: string;
        payoutEligible: boolean;
        payoutHoldReason: string | null;
      }
    >();
    const nonCpaIds = profileRows
      .filter((p) => p.access_level !== "cpa_tax_only")
      .map((p) => p.id);
    if (nonCpaIds.length > 0) {
      const CHUNK = 80;
      for (let i = 0; i < nonCpaIds.length; i += CHUNK) {
        const slice = nonCpaIds.slice(i, i + CHUNK);
        const ph = slice.map((_, idx) => `?${idx + 1}`).join(", ");
        const { results: banks } = await db
          .prepare(
            `SELECT id, profile_id, bank_name, account_holder_name, account_type,
                    routing_last4, account_last4, status, verified_at, cooling_off_until
             FROM bank_accounts
             WHERE profile_id IN (${ph}) AND status = 'active'`
          )
          .bind(...slice)
          .all<{
            id: string;
            profile_id: string;
            bank_name: string;
            account_holder_name: string;
            account_type: string;
            routing_last4: string;
            account_last4: string;
            status: string;
            verified_at: string | null;
            cooling_off_until: string;
          }>();
        for (const b of banks) {
          const elig = evaluateBankAccountPayoutEligibility(b);
          bankByProfile.set(b.profile_id, {
            id: b.id,
            bankName: b.bank_name,
            accountHolderName: b.account_holder_name,
            accountType: b.account_type,
            routingLast4: b.routing_last4,
            accountLast4: b.account_last4,
            verifiedAt: b.verified_at,
            coolingOffUntil: b.cooling_off_until,
            payoutEligible: elig.eligible,
            payoutHoldReason: elig.holdReason,
          });
        }
      }
    }

    const nowMs = Date.now();
    return c.json({
      profiles: profileRows.map((p) => {
        const bank = bankByProfile.get(p.id) ?? null;
        const addrElig = evaluatePayoutAddressEligibility(p.payout_address_cooling_off_until, nowMs);
        const profilePayout = evaluateProfilePayoutEligibility({
          distributionPreference: p.distribution_preference,
          payoutAddressCoolingOffUntil: p.payout_address_cooling_off_until,
          activeBankAccount: bank
            ? {
                status: "active",
                verified_at: bank.verifiedAt,
                cooling_off_until: bank.coolingOffUntil,
              }
            : null,
          nowMs,
        });
        return {
          ...p,
          checkPayoutEligible: addrElig.eligible,
          checkPayoutHoldReason: addrElig.holdReason,
          payoutEligible: profilePayout.eligible,
          payoutHoldReason: profilePayout.holdReason,
          bankAccount: bank,
        };
      }),
    });
  });

  // Self-service update of non-TIN profile fields (requires fresh step-up — M7! Mailing address / payout preference changes trigger cooling-off hold & fraud alerts!)
  router.patch("/profiles/:id", enforceManifestPolicy("PATCH /api/portal/profiles/:id"), async (c) => {
    const principal = c.get("principal")!;
    const profileId = c.req.param("id");
    const parsed = updatePortalProfileSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || Object.keys(parsed.data).length === 0) {
      return c.json({ error: "Invalid profile update payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const access = await getProfileAccessForPrincipal(db, principal, profileId);
    if (!access || (access !== "owner" && access !== "co_signer" && access !== "sponsor")) {
      return c.json({ error: "Forbidden" }, 403);
    }

    const [profileRow, firm] = await Promise.all([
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
    if (!profileRow) return c.json({ error: "Profile not found" }, 404);

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const coolingHours = Math.max(24, firm?.bank_cooling_off_hours ?? DEFAULT_BANK_COOLING_OFF_HOURS);
    const payoutCoolingOffUntil = new Date(nowMs + coolingHours * 3600 * 1000).toISOString();

    const sets: string[] = ["updated_at = ?1", "payout_address_cooling_off_until = ?2"];
    const binds: unknown[] = [nowIso, payoutCoolingOffUntil];
    const add = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };
    if (parsed.data.addressLine1 !== undefined) add("address_line1", parsed.data.addressLine1);
    if (parsed.data.addressLine2 !== undefined) add("address_line2", parsed.data.addressLine2);
    if (parsed.data.city !== undefined) add("city", parsed.data.city);
    if (parsed.data.state !== undefined) add("state", parsed.data.state);
    if (parsed.data.postalCode !== undefined) add("postal_code", parsed.data.postalCode);
    if (parsed.data.country !== undefined) add("country", parsed.data.country.toUpperCase());
    if (parsed.data.distributionPreference !== undefined) {
      add("distribution_preference", parsed.data.distributionPreference);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "portal.profile_updated",
      targetType: "investor_profile",
      targetId: profileId,
      metadata: { fields: Object.keys(parsed.data), payoutCoolingOffUntil },
    });

    binds.push(profileId);
    await db
      .prepare(`UPDATE investor_profiles SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
      .bind(...binds)
      .run();

    // M7: Immediate security alert to BOTH investor & all active sponsor_admins when mailing address / distribution preference changes!
    await sendPayoutAddressChangeFraudAlerts(c.env, db, {
      profileName: profileRow.profile_name,
      investorEmail: profileRow.contact_email,
      actorEmail: principal.email,
      coolingOffUntil: payoutCoolingOffUntil,
      changedFields: Object.keys(parsed.data),
    });

    return c.json({ ok: true, payoutCoolingOffUntil });
  });

  // Investor self-service Profile Sharing (strictly OWNER-only — M2: blocks sponsor_member bypassing sponsor_admin CRM route!)
  router.get(
    "/profiles/:id/shares",
    enforceManifestPolicy("GET /api/portal/profiles/:id/shares"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");
      const db = primaryDb(c.env.DB);
      const access = await getProfileAccessForPrincipal(db, principal, profileId);
      if (access !== "owner") {
        return c.json({ error: "Only the profile owner can manage profile sharing" }, 403);
      }

      const { results } = await db
        .prepare(
          `SELECT ps.id, ps.shared_with_user_id, ps.permission, ps.created_at,
                  u.email AS shared_with_email, u.full_name AS shared_with_name
           FROM profile_shares ps
           INNER JOIN users u ON u.id = ps.shared_with_user_id
           WHERE ps.profile_id = ?1 AND ps.revoked_at IS NULL
           ORDER BY ps.created_at DESC`
        )
        .bind(profileId)
        .all();

      return c.json({ shares: results });
    }
  );

  router.post(
    "/profiles/:id/shares",
    enforceManifestPolicy("POST /api/portal/profiles/:id/shares"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");
      const parsed = createSelfShareSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid profile share payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const access = await getProfileAccessForPrincipal(db, principal, profileId);
      if (access !== "owner") {
        return c.json({ error: "Only the profile owner can share this profile" }, 403);
      }

      const targetEmail = parsed.data.sharedWithEmail.toLowerCase();
      const targetUser = await db
        .prepare("SELECT id, email, full_name FROM users WHERE LOWER(email) = ?1 AND is_active = 1")
        .bind(targetEmail)
        .first<{ id: string; email: string; full_name: string }>();

      if (!targetUser) {
        return c.json(
          { error: "Target user must have an active portal account before sharing access" },
          404
        );
      }
      if (targetUser.id === principal.userId) {
        return c.json({ error: "You already own this profile" }, 400);
      }

      const shareId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      try {
        await db
          .prepare(
            `INSERT INTO profile_shares (id, profile_id, shared_with_user_id, permission, granted_by_user_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
          )
          .bind(shareId, profileId, targetUser.id, parsed.data.permission, principal.userId, nowIso)
          .run();
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "An active share already exists for this user" }, 409);
        }
        throw err;
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "portal.profile_share_granted",
        targetType: "investor_profile",
        targetId: profileId,
        metadata: {
          shareId,
          sharedWithUserId: targetUser.id,
          permission: parsed.data.permission,
        },
      });

      return c.json({ ok: true, id: shareId }, 201);
    }
  );

  router.delete(
    "/profiles/:id/shares/:shareId",
    enforceManifestPolicy("DELETE /api/portal/profiles/:id/shares/:shareId"),
    async (c) => {
      const principal = c.get("principal")!;
      const profileId = c.req.param("id");
      const shareId = c.req.param("shareId");
      const db = primaryDb(c.env.DB);
      const access = await getProfileAccessForPrincipal(db, principal, profileId);
      if (access !== "owner") {
        return c.json({ error: "Only the profile owner can revoke profile sharing" }, 403);
      }

      const nowIso = new Date().toISOString();
      const res = await db
        .prepare(
          "UPDATE profile_shares SET revoked_at = ?1 WHERE id = ?2 AND profile_id = ?3 AND revoked_at IS NULL"
        )
        .bind(nowIso, shareId, profileId)
        .run();
      if ((res.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Active profile share not found" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "portal.profile_share_revoked",
        targetType: "investor_profile",
        targetId: profileId,
        metadata: { shareId },
      });

      return c.json({ ok: true });
    }
  );

  // /app/contact-sponsor: rate-limited investor message logged into CRM activities & emailed to sponsor admins
  router.post("/contact-sponsor", enforceManifestPolicy("POST /api/portal/contact-sponsor"), async (c) => {
    const principal = c.get("principal")!;
    const limiterKey = `contact_sponsor:${await sha256Hex(principal.userId)}`;
    const stub = c.env.SECURITY_LIMITER.get(c.env.SECURITY_LIMITER.idFromName(limiterKey));
    const limRes = await stub.fetch("https://limiter/hit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ windowMs: 60 * 60_000, softLimit: 10, maxDelayMs: 30_000 }),
    });
    const limData = (await limRes.json()) as { allowed: boolean };
    if (!limData.allowed) {
      return c.json({ error: "Message rate limit reached; please try again later" }, 429);
    }

    const parsed = contactSponsorSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid contact sponsor message payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    if (parsed.data.offeringId) {
      const off = await db
        .prepare("SELECT id FROM offerings WHERE id = ?1")
        .bind(parsed.data.offeringId)
        .first<{ id: string }>();
      if (!off) {
        return c.json({ error: "Specified offering not found" }, 404);
      }
    }
    const contact = await db
      .prepare("SELECT id, full_name FROM contacts WHERE user_id = ?1 LIMIT 1")
      .bind(principal.userId)
      .first<{ id: string; full_name: string }>();

    const nowIso = new Date().toISOString();
    let activityId: string | null = null;
    if (contact) {
      activityId = crypto.randomUUID();
      await db
        .prepare(
          `INSERT INTO activities (
             id, contact_id, offering_id, activity_type, subject, body, occurred_at, created_by_user_id, created_at
           ) VALUES (?1, ?2, ?3, 'portal_message', ?4, ?5, ?6, ?7, ?6)`
        )
        .bind(
          activityId,
          contact.id,
          parsed.data.offeringId ?? null,
          parsed.data.subject,
          parsed.data.message,
          nowIso,
          principal.userId
        )
        .run();
    }

    const [firm, { results: admins }] = await Promise.all([
      db
        .prepare("SELECT firm_name, sender_email, sender_name FROM firm_settings WHERE id = 'default'")
        .first<{ firm_name: string | null; sender_email: string | null; sender_name: string | null }>(),
      db
        .prepare("SELECT email FROM users WHERE role = 'sponsor_admin' AND is_active = 1")
        .all<{ email: string }>(),
    ]);

    if (firm?.sender_email && admins.length > 0) {
      const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
      const subject = `${firmName} Investor Portal Message: ${sanitizeEmailHeaderText(parsed.data.subject)}`;
      const text = `From: ${principal.fullName} <${principal.email}>\n\n${parsed.data.message}`;
      const html = `<p><strong>From:</strong> ${escapeHtmlText(principal.fullName)} (${escapeHtmlText(
        principal.email
      )})</p><p>${escapeHtmlText(parsed.data.message).replace(/\n/g, "<br>")}</p>`;
      await Promise.all(
        admins.map((a) =>
          sendDirectTransactionalEmail(c.env, {
            fromEmail: firm.sender_email,
            fromName: firm.sender_name ?? firmName,
            toEmail: a.email,
            subject,
            text,
            html,
          }).catch(() => {})
        )
      );
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "portal.contact_sponsor_sent",
      targetType: contact ? "contact" : "user",
      targetId: contact?.id ?? principal.userId,
      metadata: { activityId, offeringId: parsed.data.offeringId ?? null },
    });

    return c.json({ ok: true, activityId }, 201);
  });

  return router;
}
