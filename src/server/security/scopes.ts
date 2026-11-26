import { isInternalSponsorRole, type AuthenticatedPrincipal } from "@server/security/sessions";

export type ProfileSharePermission = "viewer" | "cpa_tax_only" | "co_signer";

export interface ScopedProfileRow {
  id: string;
  contact_id: string;
  profile_name: string;
  entity_type: string;
  legal_name: string;
  tax_id_type: string | null;
  tax_id_last4: string | null;
  has_tax_id: number;
  address_line1: string | null;
  address_line2: string | null;
  city: string | null;
  state: string | null;
  postal_code: string | null;
  country: string;
  distribution_preference: string;
  is_active: number;
  access_level: "sponsor" | "owner" | ProfileSharePermission;
  created_at: string;
  updated_at: string;
}

/**
 * Centralized principal-scoped investor profile query (Plan v5 §3E).
 * - Sponsor roles see all profiles.
 * - Investors / CPAs see ONLY profiles owned by their linked contact OR actively shared via `profile_shares`.
 * - Never returns `tax_id_enc` ciphertext.
 */
export async function profilesForPrincipal(
  db: D1DatabaseSession | D1Database,
  principal: AuthenticatedPrincipal
): Promise<ScopedProfileRow[]> {
  if (isInternalSponsorRole(principal.role)) {
    const { results } = await db
      .prepare(
        `SELECT
           p.id, p.contact_id, p.profile_name, p.entity_type, p.legal_name,
           p.tax_id_type, p.tax_id_last4,
           CASE WHEN p.tax_id_enc IS NOT NULL THEN 1 ELSE 0 END AS has_tax_id,
           p.address_line1, p.address_line2, p.city, p.state, p.postal_code, p.country,
           p.distribution_preference, p.is_active,
           'sponsor' AS access_level,
           p.created_at, p.updated_at
         FROM investor_profiles p
         ORDER BY p.profile_name ASC`
      )
      .all<ScopedProfileRow>();
    return results;
  }

  const { results } = await db
    .prepare(
      `SELECT
         p.id, p.contact_id, p.profile_name, p.entity_type, p.legal_name,
         p.tax_id_type, p.tax_id_last4,
         CASE WHEN p.tax_id_enc IS NOT NULL THEN 1 ELSE 0 END AS has_tax_id,
         p.address_line1, p.address_line2, p.city, p.state, p.postal_code, p.country,
         p.distribution_preference, p.is_active,
         CASE
           WHEN c.user_id = ?1 THEN 'owner'
           ELSE ps.permission
         END AS access_level,
         p.created_at, p.updated_at
       FROM investor_profiles p
       INNER JOIN contacts c ON c.id = p.contact_id
       LEFT JOIN profile_shares ps
         ON ps.profile_id = p.id
         AND ps.shared_with_user_id = ?1
         AND ps.revoked_at IS NULL
       WHERE c.user_id = ?1 OR ps.id IS NOT NULL
       ORDER BY p.profile_name ASC`
    )
    .bind(principal.userId)
    .all<ScopedProfileRow>();
  return results;
}

export async function getProfileAccessForPrincipal(
  db: D1DatabaseSession | D1Database,
  principal: AuthenticatedPrincipal,
  profileId: string
): Promise<"sponsor" | "owner" | ProfileSharePermission | null> {
  if (isInternalSponsorRole(principal.role)) {
    const exists = await db
      .prepare("SELECT id FROM investor_profiles WHERE id = ?1")
      .bind(profileId)
      .first<{ id: string }>();
    return exists ? "sponsor" : null;
  }

  const row = await db
    .prepare(
      `SELECT
         CASE
           WHEN c.user_id = ?1 THEN 'owner'
           ELSE ps.permission
         END AS access_level
       FROM investor_profiles p
       INNER JOIN contacts c ON c.id = p.contact_id
       LEFT JOIN profile_shares ps
         ON ps.profile_id = p.id
         AND ps.shared_with_user_id = ?1
         AND ps.revoked_at IS NULL
       WHERE p.id = ?2 AND (c.user_id = ?1 OR ps.id IS NOT NULL)`
    )
    .bind(principal.userId, profileId)
    .first<{ access_level: "owner" | ProfileSharePermission }>();

  return row?.access_level ?? null;
}

/**
 * Principal-scoped holdings query. `cpa_tax_only` shares do NOT grant general investment/distribution view access.
 */
export async function holdingsForPrincipal(
  db: D1DatabaseSession | D1Database,
  principal: AuthenticatedPrincipal
): Promise<
  Array<{
    id: string;
    offering_id: string;
    offering_name: string;
    offering_class_id: string | null;
    offering_class_name: string | null;
    profile_id: string;
    profile_name: string;
    status: string;
    committed_cents: number;
    funded_cents: number;
    ownership_bps: number | null;
    units: string | null;
    invested_at: string | null;
  }>
> {
  if (isInternalSponsorRole(principal.role)) {
    const { results } = await db
      .prepare(
        `SELECT
           h.id, h.offering_id, o.name AS offering_name,
           h.offering_class_id, oc.name AS offering_class_name,
           h.profile_id, p.profile_name, h.status,
           h.committed_cents, h.funded_cents, h.ownership_bps, h.units, h.invested_at
         FROM holdings h
         INNER JOIN offerings o ON o.id = h.offering_id
         INNER JOIN investor_profiles p ON p.id = h.profile_id
         LEFT JOIN offering_classes oc ON oc.id = h.offering_class_id
         ORDER BY h.created_at DESC`
      )
      .all<{
        id: string;
        offering_id: string;
        offering_name: string;
        offering_class_id: string | null;
        offering_class_name: string | null;
        profile_id: string;
        profile_name: string;
        status: string;
        committed_cents: number;
        funded_cents: number;
        ownership_bps: number | null;
        units: string | null;
        invested_at: string | null;
      }>();
    return results;
  }

  const { results } = await db
    .prepare(
      `SELECT
         h.id, h.offering_id, o.name AS offering_name,
         h.offering_class_id, oc.name AS offering_class_name,
         h.profile_id, p.profile_name, h.status,
         h.committed_cents, h.funded_cents, h.ownership_bps, h.units, h.invested_at
       FROM holdings h
       INNER JOIN offerings o ON o.id = h.offering_id
       INNER JOIN investor_profiles p ON p.id = h.profile_id
       INNER JOIN contacts c ON c.id = p.contact_id
       LEFT JOIN offering_classes oc ON oc.id = h.offering_class_id
       LEFT JOIN profile_shares ps
         ON ps.profile_id = p.id
         AND ps.shared_with_user_id = ?1
         AND ps.revoked_at IS NULL
         AND ps.permission IN ('viewer', 'co_signer')
       WHERE c.user_id = ?1 OR ps.id IS NOT NULL
       ORDER BY h.created_at DESC`
    )
    .bind(principal.userId)
    .all<{
      id: string;
      offering_id: string;
      offering_name: string;
      offering_class_id: string | null;
      offering_class_name: string | null;
      profile_id: string;
      profile_name: string;
      status: string;
      committed_cents: number;
      funded_cents: number;
      ownership_bps: number | null;
      units: string | null;
      invested_at: string | null;
    }>();
  return results;
}
