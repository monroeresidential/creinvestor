import { Hono } from "hono";
import { z } from "zod";
import { decryptField, encryptField, type KeyRing } from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import {
  DEFAULT_BANK_COOLING_OFF_HOURS,
  evaluateBankAccountPayoutEligibility,
  sendBankChangeFraudAlerts,
  validateBankAccountNumber,
  validateUsRoutingNumber,
} from "@server/security/bank-controls";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { getProfileAccessForPrincipal } from "@server/security/scopes";
import { isInternalSponsorRole } from "@server/security/sessions";

const createBankAccountSchema = z.object({
  profileId: z.string().uuid(),
  bankName: z.string().trim().min(2).max(120),
  accountHolderName: z.string().trim().min(2).max(150),
  accountType: z.enum(["checking", "savings"]),
  routingNumber: z.string().trim().min(9).max(20),
  accountNumber: z.string().trim().min(4).max(24),
});

const updateBankAccountSchema = z.object({
  bankName: z.string().trim().min(2).max(120).optional(),
  accountHolderName: z.string().trim().min(2).max(150).optional(),
  accountType: z.enum(["checking", "savings"]).optional(),
  routingNumber: z.string().trim().min(9).max(20).optional(),
  accountNumber: z.string().trim().min(4).max(24).optional(),
  expectedVersion: z.number().int().positive().optional(),
});

const verifyBankAccountSchema = z.object({
  expectedVersion: z.number().int().positive(),
  expectedUpdatedAt: z.string().min(10).max(64),
  expectedAccountLast4: z.string().regex(/^\d{4}$/),
});

/**
 * Resolves effective `entered_by_role` AND persisted `sponsor_delegate_user_id` for dual-control enforcement (M2):
 * 1. If a `co_signer` whose share was granted by internal staff enters bank details, persist the staff grantor's
 *    user ID in `sponsor_delegate_user_id` (so revoking the share cannot bypass dual control) AND mark staff-sponsored.
 * 2. Independently (NO early return!), check the append-only `user_admin_recoveries` ledger: if ANY sponsor_admin
 *    has EVER recovered `principal.userId` (email change or passkey reset), also mark the entry staff-sponsored
 *    (`sponsor_member`) so dual control applies, while `POST /:id/verify` blocks BOTH `sponsor_delegate_user_id`
 *    AND every admin recorded in `user_admin_recoveries` for `entered_by_user_id`!
 */
async function resolveEffectiveBankEntryContext(
  db: D1DatabaseSession | D1Database,
  principal: { userId: string; role: string },
  profileId: string,
  access: "owner" | "co_signer" | "sponsor"
): Promise<{ effectiveEnteredByRole: string; sponsorDelegateUserId: string | null }> {
  let isStaffSponsored = false;
  let sponsorDelegateUserId: string | null = null;

  if (access === "co_signer") {
    const share = await db
      .prepare(
        `SELECT ps.granted_by_user_id, u.role AS grantor_role
         FROM profile_shares ps
         INNER JOIN users u ON u.id = ps.granted_by_user_id
         WHERE ps.profile_id = ?1 AND ps.shared_with_user_id = ?2 AND ps.revoked_at IS NULL
         LIMIT 1`
      )
      .bind(profileId, principal.userId)
      .first<{ granted_by_user_id: string; grantor_role: string }>();
    if (share && (share.grantor_role === "sponsor_admin" || share.grantor_role === "sponsor_member")) {
      isStaffSponsored = true;
      sponsorDelegateUserId = share.granted_by_user_id;
    }
  }

  if (access === "owner" || access === "co_signer") {
    const recovery = await db
      .prepare("SELECT 1 AS has_recovery FROM user_admin_recoveries WHERE user_id = ?1 LIMIT 1")
      .bind(principal.userId)
      .first<{ has_recovery: number }>();
    if (recovery?.has_recovery === 1) {
      isStaffSponsored = true;
    }
  }

  return {
    effectiveEnteredByRole: isStaffSponsored ? "sponsor_member" : principal.role,
    sponsorDelegateUserId,
  };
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

interface BankRow {
  id: string;
  profile_id: string;
  profile_name: string;
  bank_name: string;
  account_holder_name: string;
  account_type: string;
  routing_last4: string;
  account_last4: string;
  status: string;
  entered_by_user_id: string;
  entered_by_role: string;
  entered_by_name: string | null;
  sponsor_delegate_user_id: string | null;
  verified_by_user_id: string | null;
  verified_by_name: string | null;
  verified_at: string | null;
  cooling_off_until: string;
  version: number;
  created_at: string;
  updated_at: string;
}

function serializeBankRow(row: BankRow) {
  const payout = evaluateBankAccountPayoutEligibility(row);
  return {
    id: row.id,
    profileId: row.profile_id,
    profileName: row.profile_name,
    bankName: row.bank_name,
    accountHolderName: row.account_holder_name,
    accountType: row.account_type,
    routingLast4: row.routing_last4,
    accountLast4: row.account_last4,
    status: row.status,
    enteredByUserId: row.entered_by_user_id,
    enteredByRole: row.entered_by_role,
    enteredByName: row.entered_by_name,
    sponsorDelegateUserId: row.sponsor_delegate_user_id,
    requiresDualControl:
      isInternalSponsorRole(
        row.entered_by_role as "sponsor_admin" | "sponsor_member" | "co_sponsor" | "investor"
      ) || row.sponsor_delegate_user_id !== null,
    verifiedByUserId: row.verified_by_user_id,
    verifiedByName: row.verified_by_name,
    verifiedAt: row.verified_at,
    coolingOffUntil: row.cooling_off_until,
    version: row.version,
    payoutEligible: payout.eligible,
    payoutHoldReason: payout.holdReason,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createBankAccountRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // List accessible bank accounts (NEVER exposes full routing/account numbers — masked last-4 only!)
  router.get("/", enforceManifestPolicy("GET /api/bank-accounts"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);
    const url = new URL(c.req.url);
    const profileIdFilter = url.searchParams.get("profileId")?.trim() || null;

    if (isInternalSponsorRole(principal.role)) {
      const where = profileIdFilter ? "WHERE b.profile_id = ?1" : "";
      const binds = profileIdFilter ? [profileIdFilter] : [];
      const { results } = await db
        .prepare(
          `SELECT b.id, b.profile_id, p.profile_name, b.bank_name, b.account_holder_name,
                  b.account_type, b.routing_last4, b.account_last4, b.status,
                  b.entered_by_user_id, b.entered_by_role, eu.full_name AS entered_by_name,
                  b.sponsor_delegate_user_id,
                  b.verified_by_user_id, vu.full_name AS verified_by_name, b.verified_at,
                  b.cooling_off_until, b.version, b.created_at, b.updated_at
           FROM bank_accounts b
           INNER JOIN investor_profiles p ON p.id = b.profile_id
           LEFT JOIN users eu ON eu.id = b.entered_by_user_id
           LEFT JOIN users vu ON vu.id = b.verified_by_user_id
           ${where}
           ORDER BY b.updated_at DESC LIMIT 200`
        )
        .bind(...binds)
        .all<BankRow>();

      return c.json({ bankAccounts: results.map(serializeBankRow) });
    }

    // Non-sponsors: ONLY owner, co_signer, or viewer profiles (explicitly excludes `cpa_tax_only`!)
    const extraFilter = profileIdFilter ? "AND b.profile_id = ?2" : "";
    const binds = profileIdFilter ? [principal.userId, profileIdFilter] : [principal.userId];
    const { results } = await db
      .prepare(
        `SELECT DISTINCT b.id, b.profile_id, p.profile_name, b.bank_name, b.account_holder_name,
                b.account_type, b.routing_last4, b.account_last4, b.status,
                b.entered_by_user_id, b.entered_by_role, eu.full_name AS entered_by_name,
                b.sponsor_delegate_user_id,
                b.verified_by_user_id, vu.full_name AS verified_by_name, b.verified_at,
                b.cooling_off_until, b.version, b.created_at, b.updated_at
         FROM bank_accounts b
         INNER JOIN investor_profiles p ON p.id = b.profile_id
         INNER JOIN contacts c ON c.id = p.contact_id
         LEFT JOIN profile_shares ps
           ON ps.profile_id = p.id
           AND ps.shared_with_user_id = ?1
           AND ps.revoked_at IS NULL
           AND ps.permission IN ('viewer', 'co_signer')
         LEFT JOIN users eu ON eu.id = b.entered_by_user_id
         LEFT JOIN users vu ON vu.id = b.verified_by_user_id
         WHERE (c.user_id = ?1 OR ps.id IS NOT NULL)
           AND b.status = 'active'
           ${extraFilter}
         ORDER BY b.updated_at DESC LIMIT 100`
      )
      .bind(...binds)
      .all<BankRow>();

    return c.json({ bankAccounts: results.map(serializeBankRow) });
  });

  // Add encrypted bank account (requires fresh step-up; starts unverified + cooling-off hold + immediate alerts!)
  router.post("/", enforceManifestPolicy("POST /api/bank-accounts"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createBankAccountSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid bank account payload" }, 400);
    }

    const routing = validateUsRoutingNumber(parsed.data.routingNumber);
    if (!routing) {
      return c.json({ error: "Invalid 9-digit US ABA routing number" }, 400);
    }
    const accountNum = validateBankAccountNumber(parsed.data.accountNumber);
    if (!accountNum) {
      return c.json({ error: "Account number must be 4..17 digits" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const access = await getProfileAccessForPrincipal(db, principal, parsed.data.profileId);
    // Only profile owner, co_signer, or internal sponsor may enter bank details (`viewer` and `cpa_tax_only` denied!)
    if (!access || (access !== "owner" && access !== "co_signer" && access !== "sponsor")) {
      return c.json({ error: "Forbidden" }, 403);
    }

    const [profile, firm, ring] = await Promise.all([
      db
        .prepare(
          `SELECT p.id, p.profile_name, c.email AS contact_email
           FROM investor_profiles p
           INNER JOIN contacts c ON c.id = p.contact_id
           WHERE p.id = ?1`
        )
        .bind(parsed.data.profileId)
        .first<{ id: string; profile_name: string; contact_email: string | null }>(),
      db
        .prepare("SELECT bank_cooling_off_hours FROM firm_settings WHERE id = 'default'")
        .first<{ bank_cooling_off_hours: number | null }>(),
      resolveUsableKeyRing(c.env),
    ]);

    if (!profile) return c.json({ error: "Investor profile not found" }, 404);
    if (!ring) return c.json({ error: "Encryption key unavailable" }, 503);

    const bankId = crypto.randomUUID();
    const coolingHours = Math.max(24, firm?.bank_cooling_off_hours ?? DEFAULT_BANK_COOLING_OFF_HOURS);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const coolingOffUntil = new Date(nowMs + coolingHours * 3600 * 1000).toISOString();

    const [routingEnc, accountEnc] = await Promise.all([
      encryptField(ring, {
        table: "bank_accounts",
        column: "routing_number",
        rowId: bankId,
        plaintext: routing,
      }),
      encryptField(ring, {
        table: "bank_accounts",
        column: "account_number",
        rowId: bankId,
        plaintext: accountNum,
      }),
    ]);

    const { effectiveEnteredByRole, sponsorDelegateUserId } = await resolveEffectiveBankEntryContext(
      db,
      principal,
      profile.id,
      access
    );

    // Disable prior active bank accounts on this profile atomically so only one active payout account exists per profile
    await db.batch([
      db
        .prepare(
          "UPDATE bank_accounts SET status = 'disabled', version = version + 1, updated_at = ?1 WHERE profile_id = ?2 AND status = 'active'"
        )
        .bind(nowIso, profile.id),
      db
        .prepare(
          `INSERT INTO bank_accounts (
             id, profile_id, bank_name, account_holder_name, account_type,
             routing_number_enc, account_number_enc, bank_key_version,
             routing_last4, account_last4, status, entered_by_user_id, entered_by_role,
             sponsor_delegate_user_id, verified_by_user_id, verified_at, cooling_off_until,
             version, created_at, updated_at
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active', ?11, ?12, ?13, NULL, NULL, ?14, 1, ?15, ?15)`
        )
        .bind(
          bankId,
          profile.id,
          parsed.data.bankName,
          parsed.data.accountHolderName,
          parsed.data.accountType,
          routingEnc,
          accountEnc,
          ring.activeVersion,
          routing.slice(-4),
          accountNum.slice(-4),
          principal.userId,
          effectiveEnteredByRole,
          sponsorDelegateUserId,
          coolingOffUntil,
          nowIso
        ),
    ]);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "bank_account.created",
      targetType: "bank_account",
      targetId: bankId,
      metadata: {
        profileId: profile.id,
        bankName: parsed.data.bankName,
        accountLast4: accountNum.slice(-4),
        enteredByRole: effectiveEnteredByRole,
        sponsorDelegateUserId,
        coolingOffUntil,
      },
    });

    await sendBankChangeFraudAlerts(c.env, db, {
      actionLabel: "added",
      profileName: profile.profile_name,
      bankName: parsed.data.bankName,
      accountLast4: accountNum.slice(-4),
      investorEmail: profile.contact_email,
      actorEmail: principal.email,
      coolingOffUntil,
    });

    return c.json(
      {
        ok: true,
        id: bankId,
        routingLast4: routing.slice(-4),
        accountLast4: accountNum.slice(-4),
        version: 1,
        updatedAt: nowIso,
        coolingOffUntil,
        payoutEligible: false,
      },
      201
    );
  });

  // Update bank account (requires fresh step-up; resets verification & restarts full cooling-off hold + fraud alerts!)
  router.patch("/:id", enforceManifestPolicy("PATCH /api/bank-accounts/:id"), async (c) => {
    const principal = c.get("principal")!;
    const bankId = c.req.param("id");
    const parsed = updateBankAccountSchema.safeParse(await c.req.json().catch(() => null));
    if (
      !parsed.success ||
      Object.keys(parsed.data).filter((k) => k !== "expectedVersion").length === 0
    ) {
      return c.json({ error: "Invalid bank account update payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare(
        `SELECT b.id, b.profile_id, b.bank_name, b.account_holder_name, b.account_type,
                b.routing_number_enc, b.account_number_enc, b.bank_key_version,
                b.routing_last4, b.account_last4, b.status, b.version, b.updated_at,
                p.profile_name, c.email AS contact_email
         FROM bank_accounts b
         INNER JOIN investor_profiles p ON p.id = b.profile_id
         INNER JOIN contacts c ON c.id = p.contact_id
         WHERE b.id = ?1`
      )
      .bind(bankId)
      .first<{
        id: string;
        profile_id: string;
        bank_name: string;
        account_holder_name: string;
        account_type: string;
        routing_number_enc: string;
        account_number_enc: string;
        bank_key_version: number;
        routing_last4: string;
        account_last4: string;
        status: string;
        version: number;
        updated_at: string;
        profile_name: string;
        contact_email: string | null;
      }>();

    if (!existing || existing.status !== "active") {
      return c.json({ error: "Active bank account not found" }, 404);
    }

    if (
      parsed.data.expectedVersion !== undefined &&
      existing.version !== parsed.data.expectedVersion
    ) {
      return c.json(
        { error: "Bank account was modified concurrently; please reload and retry", code: "STALE_BANK_VERSION" },
        409
      );
    }

    const access = await getProfileAccessForPrincipal(db, principal, existing.profile_id);
    if (!access || (access !== "owner" && access !== "co_signer" && access !== "sponsor")) {
      return c.json({ error: "Forbidden" }, 403);
    }

    const [firm, ring] = await Promise.all([
      db
        .prepare("SELECT bank_cooling_off_hours FROM firm_settings WHERE id = 'default'")
        .first<{ bank_cooling_off_hours: number | null }>(),
      resolveUsableKeyRing(c.env),
    ]);
    if (!ring) return c.json({ error: "Encryption key unavailable" }, 503);

    let nextRoutingEnc = existing.routing_number_enc;
    let nextRoutingLast4 = existing.routing_last4;
    let nextAccountEnc = existing.account_number_enc;
    let nextAccountLast4 = existing.account_last4;
    let nextKv = existing.bank_key_version;

    if (parsed.data.routingNumber !== undefined) {
      const routing = validateUsRoutingNumber(parsed.data.routingNumber);
      if (!routing) return c.json({ error: "Invalid 9-digit US ABA routing number" }, 400);
      nextRoutingEnc = await encryptField(ring, {
        table: "bank_accounts",
        column: "routing_number",
        rowId: bankId,
        plaintext: routing,
      });
      nextRoutingLast4 = routing.slice(-4);
      nextKv = ring.activeVersion;
    }

    if (parsed.data.accountNumber !== undefined) {
      const acct = validateBankAccountNumber(parsed.data.accountNumber);
      if (!acct) return c.json({ error: "Account number must be 4..17 digits" }, 400);
      nextAccountEnc = await encryptField(ring, {
        table: "bank_accounts",
        column: "account_number",
        rowId: bankId,
        plaintext: acct,
      });
      nextAccountLast4 = acct.slice(-4);
      nextKv = ring.activeVersion;
    }

    // If only one of routing/account was updated during a key rotation window, also re-encrypt the sibling so bank_key_version stays consistent!
    if (nextKv !== existing.bank_key_version) {
      if (parsed.data.routingNumber === undefined) {
        const plainR = await decryptField(ring, {
          table: "bank_accounts",
          column: "routing_number",
          rowId: bankId,
          ciphertext: existing.routing_number_enc,
        });
        nextRoutingEnc = await encryptField(ring, {
          table: "bank_accounts",
          column: "routing_number",
          rowId: bankId,
          plaintext: plainR,
        });
      }
      if (parsed.data.accountNumber === undefined) {
        const plainA = await decryptField(ring, {
          table: "bank_accounts",
          column: "account_number",
          rowId: bankId,
          ciphertext: existing.account_number_enc,
        });
        nextAccountEnc = await encryptField(ring, {
          table: "bank_accounts",
          column: "account_number",
          rowId: bankId,
          plaintext: plainA,
        });
      }
    }

    const coolingHours = Math.max(24, firm?.bank_cooling_off_hours ?? DEFAULT_BANK_COOLING_OFF_HOURS);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const coolingOffUntil = new Date(nowMs + coolingHours * 3600 * 1000).toISOString();
    const nextBankName = parsed.data.bankName ?? existing.bank_name;

    const { effectiveEnteredByRole, sponsorDelegateUserId } = await resolveEffectiveBankEntryContext(
      db,
      principal,
      existing.profile_id,
      access
    );

    const casVersion = parsed.data.expectedVersion ?? existing.version;
    // Strict compare-and-swap on monotonic integer `version` AND `updated_at` BEFORE writing audit entry (H1).
    const patchRes = await db
      .prepare(
        `UPDATE bank_accounts
         SET bank_name = ?1, account_holder_name = ?2, account_type = ?3,
             routing_number_enc = ?4, account_number_enc = ?5, bank_key_version = ?6,
             routing_last4 = ?7, account_last4 = ?8,
             entered_by_user_id = ?9, entered_by_role = ?10,
             sponsor_delegate_user_id = ?11,
             verified_by_user_id = NULL, verified_at = NULL,
             cooling_off_until = ?12, version = version + 1, updated_at = ?13
         WHERE id = ?14 AND status = 'active' AND version = ?15 AND updated_at = ?16`
      )
      .bind(
        nextBankName,
        parsed.data.accountHolderName ?? existing.account_holder_name,
        parsed.data.accountType ?? existing.account_type,
        nextRoutingEnc,
        nextAccountEnc,
        nextKv,
        nextRoutingLast4,
        nextAccountLast4,
        principal.userId,
        effectiveEnteredByRole,
        sponsorDelegateUserId,
        coolingOffUntil,
        nowIso,
        bankId,
        casVersion,
        existing.updated_at
      )
      .run();

    if ((patchRes.meta?.changes ?? 0) !== 1) {
      return c.json(
        { error: "Bank account was modified concurrently; please reload and retry", code: "STALE_BANK_VERSION" },
        409
      );
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "bank_account.updated",
      targetType: "bank_account",
      targetId: bankId,
      metadata: {
        profileId: existing.profile_id,
        accountLast4: nextAccountLast4,
        enteredByRole: effectiveEnteredByRole,
        sponsorDelegateUserId,
        version: existing.version + 1,
        coolingOffUntil,
      },
    });

    await sendBankChangeFraudAlerts(c.env, db, {
      actionLabel: "updated",
      profileName: existing.profile_name,
      bankName: nextBankName,
      accountLast4: nextAccountLast4,
      investorEmail: existing.contact_email,
      actorEmail: principal.email,
      coolingOffUntil,
    });

    return c.json({
      ok: true,
      version: existing.version + 1,
      accountLast4: nextAccountLast4,
      updatedAt: nowIso,
      coolingOffUntil,
      payoutEligible: false,
    });
  });

  // Disable a bank account (requires fresh step-up; sends security alert!)
  router.delete("/:id", enforceManifestPolicy("DELETE /api/bank-accounts/:id"), async (c) => {
    const principal = c.get("principal")!;
    const bankId = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const existing = await db
      .prepare(
        `SELECT b.id, b.profile_id, b.bank_name, b.account_last4, b.cooling_off_until, b.status,
                p.profile_name, c.email AS contact_email
         FROM bank_accounts b
         INNER JOIN investor_profiles p ON p.id = b.profile_id
         INNER JOIN contacts c ON c.id = p.contact_id
         WHERE b.id = ?1`
      )
      .bind(bankId)
      .first<{
        id: string;
        profile_id: string;
        bank_name: string;
        account_last4: string;
        cooling_off_until: string;
        status: string;
        profile_name: string;
        contact_email: string | null;
      }>();

    if (!existing || existing.status !== "active") {
      return c.json({ error: "Active bank account not found" }, 404);
    }

    const access = await getProfileAccessForPrincipal(db, principal, existing.profile_id);
    if (!access || (access !== "owner" && access !== "co_signer" && access !== "sponsor")) {
      return c.json({ error: "Forbidden" }, 403);
    }

    const nowIso = new Date().toISOString();
    const delRes = await db
      .prepare(
        "UPDATE bank_accounts SET status = 'disabled', version = version + 1, updated_at = ?1 WHERE id = ?2 AND status = 'active'"
      )
      .bind(nowIso, bankId)
      .run();
    if ((delRes.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "Active bank account not found" }, 404);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "bank_account.disabled",
      targetType: "bank_account",
      targetId: bankId,
      metadata: { profileId: existing.profile_id, accountLast4: existing.account_last4 },
    });

    await sendBankChangeFraudAlerts(c.env, db, {
      actionLabel: "disabled",
      profileName: existing.profile_name,
      bankName: existing.bank_name,
      accountLast4: existing.account_last4,
      investorEmail: existing.contact_email,
      actorEmail: principal.email,
      coolingOffUntil: existing.cooling_off_until,
    });

    return c.json({ ok: true });
  });

  // Verify bank account (step_up_sponsor_admin + strict atomic CAS & dual control `verified_by !== entered_by` — H1, M2!)
  router.post("/:id/verify", enforceManifestPolicy("POST /api/bank-accounts/:id/verify"), async (c) => {
    const principal = c.get("principal")!;
    const bankId = c.req.param("id");
    const parsed = verifyBankAccountSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        {
          error:
            "Verification requires expectedVersion, expectedUpdatedAt, and expectedAccountLast4 matching the bank details reviewed",
        },
        400
      );
    }

    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare(
        `SELECT b.id, b.profile_id, b.status, b.entered_by_user_id, b.entered_by_role,
                b.sponsor_delegate_user_id, b.verified_at, b.cooling_off_until,
                b.version, b.updated_at, b.account_last4,
                EXISTS (
                  SELECT 1 FROM user_admin_recoveries uar
                  WHERE uar.user_id = b.entered_by_user_id
                    AND uar.recovered_by_user_id = ?2
                ) AS verifier_recovered_enterer
         FROM bank_accounts b WHERE b.id = ?1`
      )
      .bind(bankId, principal.userId)
      .first<{
        id: string;
        profile_id: string;
        status: string;
        entered_by_user_id: string;
        entered_by_role: string;
        sponsor_delegate_user_id: string | null;
        verified_at: string | null;
        cooling_off_until: string;
        version: number;
        updated_at: string;
        account_last4: string;
        verifier_recovered_enterer: number;
      }>();

    if (!existing || existing.status !== "active") {
      return c.json({ error: "Active bank account not found" }, 404);
    }

    if (
      existing.version !== parsed.data.expectedVersion ||
      existing.updated_at !== parsed.data.expectedUpdatedAt ||
      existing.account_last4 !== parsed.data.expectedAccountLast4
    ) {
      return c.json(
        {
          error: "Bank account details changed since you loaded them; reload and review the latest details before verifying",
          code: "STALE_BANK_VERSION",
        },
        409
      );
    }

    // Plan v5 §3E + M2: Strict dual control blocking:
    // 1. Same staff user who entered/patched the bank details,
    // 2. Staff grantor persisted on `sponsor_delegate_user_id` (even after revoking the co_signer share), AND
    // 3. ANY sponsor_admin recorded in the permanent append-only `user_admin_recoveries` table for `entered_by_user_id`!
    const isStaffEntry = isInternalSponsorRole(
      existing.entered_by_role as "sponsor_admin" | "sponsor_member" | "co_sponsor" | "investor"
    );
    if (
      (isStaffEntry && existing.entered_by_user_id === principal.userId) ||
      existing.sponsor_delegate_user_id === principal.userId ||
      existing.verifier_recovered_enterer === 1
    ) {
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "bank_account.dual_control_blocked",
        targetType: "bank_account",
        targetId: bankId,
        metadata: {
          profileId: existing.profile_id,
          sponsorDelegateUserId: existing.sponsor_delegate_user_id,
          verifierRecoveredEnterer: existing.verifier_recovered_enterer === 1,
        },
      }).catch(() => {});
      return c.json(
        {
          error:
            "Dual-control required: a different sponsor administrator must verify staff-entered, sponsor-delegated, or admin-recovered bank details",
          code: "DUAL_CONTROL_VIOLATION",
        },
        403
      );
    }

    const nowIso = new Date().toISOString();
    // Atomic CAS UPDATE enforces reviewed integer version, updated_at, last-4, unverified state, AND ALL dual-control predicates inside SQLite itself (H1, M2)!
    const verifyRes = await db
      .prepare(
        `UPDATE bank_accounts
         SET verified_by_user_id = ?1, verified_at = ?2, version = version + 1, updated_at = ?2
         WHERE id = ?3
           AND status = 'active'
           AND verified_at IS NULL
           AND version = ?4
           AND updated_at = ?5
           AND account_last4 = ?6
           AND NOT (entered_by_role IN ('sponsor_admin', 'sponsor_member') AND entered_by_user_id = ?1)
           AND (sponsor_delegate_user_id IS NULL OR sponsor_delegate_user_id != ?1)
           AND NOT EXISTS (
             SELECT 1 FROM user_admin_recoveries uar
             WHERE uar.user_id = bank_accounts.entered_by_user_id
               AND uar.recovered_by_user_id = ?1
           )`
      )
      .bind(
        principal.userId,
        nowIso,
        bankId,
        parsed.data.expectedVersion,
        parsed.data.expectedUpdatedAt,
        parsed.data.expectedAccountLast4
      )
      .run();

    if ((verifyRes.meta?.changes ?? 0) !== 1) {
      return c.json(
        {
          error: "Bank account changed or failed dual-control check during verification; please reload",
          code: "STALE_BANK_VERSION",
        },
        409
      );
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "bank_account.verified",
      targetType: "bank_account",
      targetId: bankId,
      metadata: {
        profileId: existing.profile_id,
        enteredByUserId: existing.entered_by_user_id,
        accountLast4: parsed.data.expectedAccountLast4,
        version: existing.version + 1,
        coolingOffUntil: existing.cooling_off_until,
      },
    });

    const payout = evaluateBankAccountPayoutEligibility({
      status: existing.status,
      verified_at: nowIso,
      cooling_off_until: existing.cooling_off_until,
    });

    return c.json({
      ok: true,
      version: existing.version + 1,
      verifiedAt: nowIso,
      updatedAt: nowIso,
      coolingOffUntil: existing.cooling_off_until,
      payoutEligible: payout.eligible,
      payoutHoldReason: payout.holdReason,
    });
  });

  // Audited, step-up sponsor_admin reveal of decrypted bank routing & account numbers (for wire/ACH setup)
  router.post("/:id/reveal", enforceManifestPolicy("POST /api/bank-accounts/:id/reveal"), async (c) => {
    const principal = c.get("principal")!;
    const bankId = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const existing = await db
      .prepare(
        `SELECT id, profile_id, bank_name, account_holder_name, account_type,
                routing_number_enc, account_number_enc, status
         FROM bank_accounts WHERE id = ?1`
      )
      .bind(bankId)
      .first<{
        id: string;
        profile_id: string;
        bank_name: string;
        account_holder_name: string;
        account_type: string;
        routing_number_enc: string;
        account_number_enc: string;
        status: string;
      }>();

    if (!existing) return c.json({ error: "Bank account not found" }, 404);
    const ring = await resolveUsableKeyRing(c.env);
    if (!ring) return c.json({ error: "Encryption key unavailable" }, 503);

    const [routingNumber, accountNumber] = await Promise.all([
      decryptField(ring, {
        table: "bank_accounts",
        column: "routing_number",
        rowId: existing.id,
        ciphertext: existing.routing_number_enc,
      }),
      decryptField(ring, {
        table: "bank_accounts",
        column: "account_number",
        rowId: existing.id,
        ciphertext: existing.account_number_enc,
      }),
    ]);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "bank_account.revealed",
      targetType: "bank_account",
      targetId: existing.id,
      metadata: { profileId: existing.profile_id },
    });

    return c.json({
      ok: true,
      bankName: existing.bank_name,
      accountHolderName: existing.account_holder_name,
      accountType: existing.account_type,
      routingNumber,
      accountNumber,
    });
  });

  return router;
}
