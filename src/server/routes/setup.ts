import { Hono } from "hono";
import { z } from "zod";
import {
  KeyRing,
  computeKeyFingerprint,
  decryptField,
  encryptField,
  verifyKeyFingerprint,
} from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import { FIRM_SETTINGS_ROW_UUID } from "@server/db/schema";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { sanitizeEmailHeaderText } from "@server/security/direct-email";
import { isRequestOnCanonicalDomain, normalizeCanonicalDomain } from "@server/security/host-csrf";
import { invalidateKeyRingCache } from "@server/security/keyring-runtime";
import { hashPassword, validatePasswordPolicy } from "@server/security/password";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { createSession } from "@server/security/sessions";
import {
  buildTotpUri,
  generateRecoveryCodes,
  generateTotpSecret,
  sha256Hex,
  verifyTotpCode,
} from "@server/security/totp";
import {
  isVerifiedLocalhost,
  resolveTurnstileConfig,
  verifyTurnstileToken,
} from "@server/security/turnstile";

const domainSchema = z.object({
  setupToken: z.string().min(1).optional(),
  canonicalDomain: z.string().min(1).max(253),
  firmName: z.string().trim().min(1).max(120),
  senderEmail: z.string().email().max(254).optional(),
  senderName: z.string().trim().min(1).max(120).optional(),
});

const recoveryKitSchema = z.object({
  setupToken: z.string().min(1).optional(),
  masterKeyConfirmation: z.string().min(1),
});

const initTotpSchema = z.object({
  setupToken: z.string().min(1).optional(),
  adminEmail: z.string().email().max(254),
});

const completeSchema = z.object({
  setupToken: z.string().min(1).optional(),
  adminEmail: z.string().email().max(254),
  adminFullName: z.string().trim().min(1).max(120),
  adminPassword: z.string().min(12).max(128),
  totpCode: z.string().min(6).max(10),
  turnstileToken: z.string().optional(),
});

interface FirmSetupRow {
  canonical_domain: string | null;
  firm_name: string | null;
  setup_step: number;
  setup_recovery_confirmed_at: string | null;
  setup_recovery_fingerprint: string | null;
  setup_totp_email: string | null;
  setup_totp_secret_enc: string | null;
  setup_completed_at: string | null;
}

async function checkSetupRateLimit(env: Env, request: Request): Promise<boolean> {
  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const key = `setup:${await sha256Hex(ip)}`;
  const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(key));
  const res = await stub.fetch("https://limiter/hit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ windowMs: 15 * 60 * 1000, softLimit: 10, maxDelayMs: 30_000 }),
  });
  const data = (await res.json()) as { allowed: boolean };
  return data.allowed;
}

async function getFirmSetupRow(db: D1DatabaseSession | D1Database): Promise<FirmSetupRow | null> {
  return db
    .prepare(
      `SELECT canonical_domain, firm_name, setup_step, setup_recovery_confirmed_at, setup_recovery_fingerprint, setup_totp_email, setup_totp_secret_enc, setup_completed_at
       FROM firm_settings WHERE id = 'default'`
    )
    .first<FirmSetupRow>();
}

export function createSetupRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // Step 1: Collect canonical domain & firm name (resettable with SETUP_TOKEN before setup completes)
  router.post("/domain", enforceManifestPolicy("POST /api/setup/domain"), async (c) => {
    if (!(await checkSetupRateLimit(c.env, c.req.raw))) {
      return c.json({ error: "Too many setup attempts; wait briefly and retry" }, 429);
    }

    const parsed = domainSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid setup domain payload" }, 400);
    }

    const canonical = normalizeCanonicalDomain(parsed.data.canonicalDomain, {
      allowLocalhost: isVerifiedLocalhost(c.req.raw, c.env),
    });
    if (!canonical) {
      return c.json(
        {
          error:
            "Invalid canonical domain hostname (*.workers.dev and localhost are not permitted in production)",
        },
        400
      );
    }

    const db = primaryDb(c.env.DB);
    const existing = await getFirmSetupRow(db);
    if (existing && (existing.setup_step >= 2 || existing.setup_completed_at !== null)) {
      return c.json({ error: "Setup has already been completed and is permanently locked" }, 403);
    }

    const cleanFirmName = sanitizeEmailHeaderText(parsed.data.firmName);
    const cleanSenderName = sanitizeEmailHeaderText(parsed.data.senderName ?? cleanFirmName);
    const nowIso = new Date().toISOString();

    await db
      .prepare(
        `INSERT INTO firm_settings (id, canonical_domain, firm_name, sender_email, sender_name, setup_step, created_at, updated_at)
         VALUES ('default', ?1, ?2, ?3, ?4, 1, ?5, ?5)
         ON CONFLICT(id) DO UPDATE SET
           canonical_domain = excluded.canonical_domain,
           firm_name = excluded.firm_name,
           sender_email = excluded.sender_email,
           sender_name = excluded.sender_name,
           setup_step = 1,
           setup_recovery_confirmed_at = NULL,
           setup_recovery_fingerprint = NULL,
           setup_totp_email = NULL,
           setup_totp_secret_enc = NULL,
           setup_totp_secret_key_version = NULL,
           updated_at = excluded.updated_at
         WHERE firm_settings.setup_step < 2 AND firm_settings.setup_completed_at IS NULL`
      )
      .bind(
        canonical,
        cleanFirmName,
        parsed.data.senderEmail?.toLowerCase() ?? null,
        cleanSenderName,
        nowIso
      )
      .run();

    return c.json({
      ok: true,
      setupStep: 1,
      canonicalDomain: canonical,
      nextInstruction: `Attach ${canonical} as a Custom Domain in Cloudflare Workers, then open https://${canonical} to complete Recovery Kit verification and admin creation.`,
    });
  });

  // Step 2: Verify offline Recovery Kit by re-entering ENCRYPTION_MASTER_KEY; pins confirmed fingerprint (M2)
  router.post(
    "/verify-recovery-kit",
    enforceManifestPolicy("POST /api/setup/verify-recovery-kit"),
    async (c) => {
      if (!(await checkSetupRateLimit(c.env, c.req.raw))) {
        return c.json({ error: "Too many setup attempts; wait briefly and retry" }, 429);
      }

      const parsed = recoveryKitSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid recovery kit confirmation payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const firm = await getFirmSetupRow(db);
      if (!firm || firm.setup_step < 1 || !firm.canonical_domain) {
        return c.json({ error: "Complete Step 1 (canonical domain) first" }, 409);
      }
      if (firm.setup_step >= 2 || firm.setup_completed_at !== null) {
        return c.json({ error: "Setup has already been completed and is permanently locked" }, 403);
      }
      if (!isRequestOnCanonicalDomain(c.req.raw, firm.canonical_domain, c.env)) {
        return c.json(
          {
            error: `Remaining setup steps must be completed on your canonical domain (${firm.canonical_domain})`,
            code: "CANONICAL_DOMAIN_REQUIRED",
          },
          421
        );
      }

      if (!c.env.ENCRYPTION_MASTER_KEY) {
        return c.json({ error: "ENCRYPTION_MASTER_KEY secret is not configured" }, 503);
      }

      let expectedFingerprint: string;
      try {
        expectedFingerprint = await computeKeyFingerprint(c.env.ENCRYPTION_MASTER_KEY);
      } catch (err) {
        return c.json(
          {
            error:
              err instanceof Error
                ? err.message
                : "ENCRYPTION_MASTER_KEY failed 32-byte random key validation",
          },
          503
        );
      }

      const matches = await verifyKeyFingerprint(
        parsed.data.masterKeyConfirmation,
        expectedFingerprint
      );
      if (!matches) {
        return c.json(
          {
            error:
              "Re-entered Recovery Kit key does not match the deployed ENCRYPTION_MASTER_KEY",
          },
          400
        );
      }

      const nowIso = new Date().toISOString();
      await db
        .prepare(
          `UPDATE firm_settings
           SET setup_recovery_confirmed_at = ?1, setup_recovery_fingerprint = ?2, updated_at = ?1
           WHERE id = 'default' AND setup_step = 1`
        )
        .bind(nowIso, expectedFingerprint)
        .run();

      return c.json({
        ok: true,
        keyVersion: 1,
        fingerprintPrefix: expectedFingerprint.slice(0, 12),
      });
    }
  );

  // Step 2.5: Generate TOTP secret pinned to adminEmail & confirmed Recovery Kit fingerprint
  router.post("/init-totp", enforceManifestPolicy("POST /api/setup/init-totp"), async (c) => {
    if (!(await checkSetupRateLimit(c.env, c.req.raw))) {
      return c.json({ error: "Too many setup attempts; wait briefly and retry" }, 429);
    }

    const parsed = initTotpSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid TOTP initialization payload" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const firm = await getFirmSetupRow(db);
    if (
      !firm ||
      firm.setup_step < 1 ||
      !firm.canonical_domain ||
      !firm.setup_recovery_confirmed_at ||
      !firm.setup_recovery_fingerprint
    ) {
      return c.json({ error: "Complete Step 1 (domain) and Step 2 (Recovery Kit) first" }, 409);
    }
    if (firm.setup_step >= 2 || firm.setup_completed_at !== null) {
      return c.json({ error: "Setup has already been completed and is permanently locked" }, 403);
    }
    if (!isRequestOnCanonicalDomain(c.req.raw, firm.canonical_domain, c.env)) {
      return c.json({ error: `Must run on canonical domain (${firm.canonical_domain})` }, 421);
    }
    if (!c.env.ENCRYPTION_MASTER_KEY) {
      return c.json({ error: "ENCRYPTION_MASTER_KEY is missing" }, 503);
    }

    let ring: KeyRing;
    try {
      ring = await KeyRing.create({
        activeVersion: 1,
        entries: [
          {
            version: 1,
            keyBase64: c.env.ENCRYPTION_MASTER_KEY,
            expectedFingerprint: firm.setup_recovery_fingerprint,
          },
        ],
      });
    } catch {
      return c.json(
        {
          error:
            "ENCRYPTION_MASTER_KEY changed after Recovery Kit confirmation; re-verify Recovery Kit first",
        },
        409
      );
    }

    const adminEmail = parsed.data.adminEmail.trim().toLowerCase();
    const secretBase32 = generateTotpSecret();
    const secretEnc = await encryptField(ring, {
      table: "firm_settings",
      column: "setup_totp_secret",
      rowId: FIRM_SETTINGS_ROW_UUID,
      plaintext: secretBase32,
    });

    await db
      .prepare(
        `UPDATE firm_settings
         SET setup_totp_email = ?1, setup_totp_secret_enc = ?2, setup_totp_secret_key_version = 1, updated_at = ?3
         WHERE id = 'default' AND setup_step = 1`
      )
      .bind(adminEmail, secretEnc, new Date().toISOString())
      .run();

    const otpauthUri = buildTotpUri({
      issuer: firm.firm_name ?? "CREInvestor",
      accountName: adminEmail,
      secretBase32,
    });

    return c.json({ ok: true, secretBase32, otpauthUri });
  });

  // Step 3: Verify Turnstile + pinned fingerprint + TOTP, atomically batch lock/v1/admin/recovery-codes (M2, M3, H3)
  router.post("/complete", enforceManifestPolicy("POST /api/setup/complete"), async (c) => {
    if (!(await checkSetupRateLimit(c.env, c.req.raw))) {
      return c.json({ error: "Too many setup attempts; wait briefly and retry" }, 429);
    }

    const parsed = completeSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid setup completion payload" }, 400);
    }

    const pwErr = validatePasswordPolicy(parsed.data.adminPassword);
    if (pwErr) {
      return c.json({ error: pwErr }, 400);
    }

    const db = primaryDb(c.env.DB);
    const firm = await getFirmSetupRow(db);
    if (
      !firm ||
      firm.setup_step < 1 ||
      !firm.canonical_domain ||
      !firm.setup_recovery_confirmed_at ||
      !firm.setup_recovery_fingerprint ||
      !firm.setup_totp_secret_enc ||
      !firm.setup_totp_email
    ) {
      return c.json(
        { error: "Complete domain, Recovery Kit confirmation, and TOTP initialization first" },
        409
      );
    }
    if (firm.setup_step >= 2 || firm.setup_completed_at !== null) {
      return c.json({ error: "Setup has already been completed and is permanently locked" }, 403);
    }
    if (!isRequestOnCanonicalDomain(c.req.raw, firm.canonical_domain, c.env)) {
      return c.json(
        { error: `Must complete setup on canonical domain (${firm.canonical_domain})` },
        421
      );
    }

    const email = parsed.data.adminEmail.trim().toLowerCase();
    if (email !== firm.setup_totp_email) {
      return c.json(
        { error: "Admin email must match the email used to initialize TOTP" },
        400
      );
    }

    // Verify Turnstile works BEFORE locking setup so admin cannot be locked out on next login (H3).
    const tsConfig = await resolveTurnstileConfig({
      env: c.env,
      ring: null,
      firmSiteKey: null,
      firmSecretKeyEnc: null,
    });
    const tsCheck = await verifyTurnstileToken({
      request: c.req.raw,
      env: c.env,
      config: tsConfig,
      token: parsed.data.turnstileToken,
      expectedHostname: firm.canonical_domain,
      expectedAction: "setup",
    });
    if (!tsCheck.ok) {
      return c.json(
        {
          error: `Turnstile verification required before completing setup: ${tsCheck.reason}`,
          code: "TURNSTILE_FAILED",
        },
        403
      );
    }

    if (!c.env.ENCRYPTION_MASTER_KEY) {
      return c.json({ error: "ENCRYPTION_MASTER_KEY is missing" }, 503);
    }

    // Verify deployed key STILL matches the Recovery Kit fingerprint confirmed in Step 2 (M2).
    let ring: KeyRing;
    try {
      ring = await KeyRing.create({
        activeVersion: 1,
        entries: [
          {
            version: 1,
            keyBase64: c.env.ENCRYPTION_MASTER_KEY,
            expectedFingerprint: firm.setup_recovery_fingerprint,
          },
        ],
      });
    } catch {
      return c.json(
        {
          error:
            "ENCRYPTION_MASTER_KEY no longer matches the Recovery Kit fingerprint confirmed in Step 2",
        },
        409
      );
    }

    const totpSecret = await decryptField(ring, {
      table: "firm_settings",
      column: "setup_totp_secret",
      rowId: FIRM_SETTINGS_ROW_UUID,
      ciphertext: firm.setup_totp_secret_enc,
    });
    const totpCheck = await verifyTotpCode({
      secretBase32: totpSecret,
      code: parsed.data.totpCode,
      lastUsedStep: null,
    });
    if (!totpCheck.valid) {
      return c.json({ error: "Invalid 6-digit TOTP code" }, 400);
    }

    const nowIso = new Date().toISOString();
    const userId = crypto.randomUUID();
    const [passwordHash, userTotpEnc, generatedCodes] = await Promise.all([
      hashPassword(parsed.data.adminPassword),
      encryptField(ring, {
        table: "users",
        column: "totp_secret",
        rowId: userId,
        plaintext: totpSecret,
      }),
      generateRecoveryCodes(10),
    ]);

    // Single atomic D1 batch: conditional lock + key_versions v1 + admin user + 10 recovery codes (M3).
    // Uses a guarded subquery so if the setup_step=1 lock does not match, the whole batch rolls back.
    const batchStatements = [
      db
        .prepare(
          `UPDATE firm_settings
           SET setup_step = 2,
               setup_completed_at = ?1,
               setup_totp_secret_enc = NULL,
               setup_totp_secret_key_version = NULL,
               setup_totp_email = NULL,
               updated_at = ?1
           WHERE id = 'default'
             AND setup_step = 1
             AND setup_completed_at IS NULL
             AND canonical_domain = ?2
             AND setup_recovery_fingerprint = ?3
             AND setup_totp_secret_enc = ?4`
        )
        .bind(
          nowIso,
          firm.canonical_domain,
          firm.setup_recovery_fingerprint,
          firm.setup_totp_secret_enc
        ),
      db
        .prepare(
          `INSERT INTO key_versions (version, fingerprint, status, recovery_confirmed_at, created_at, activated_at)
           SELECT 1, ?1, 'active', ?2, ?3, ?3
           WHERE EXISTS (SELECT 1 FROM firm_settings WHERE id = 'default' AND setup_step = 2 AND setup_completed_at = ?3)`
        )
        .bind(ring.active().fingerprint, firm.setup_recovery_confirmed_at, nowIso),
      db
        .prepare(
          `INSERT INTO users
           (id, email, full_name, role, password_hash, totp_secret_enc, totp_secret_key_version, totp_enabled, totp_enrolled_at, totp_last_used_step, email_verified_at, is_active, created_at, updated_at)
           SELECT ?1, ?2, ?3, 'sponsor_admin', ?4, ?5, 1, 1, ?6, ?7, ?6, 1, ?6, ?6
           WHERE EXISTS (SELECT 1 FROM firm_settings WHERE id = 'default' AND setup_step = 2 AND setup_completed_at = ?6)`
        )
        .bind(
          userId,
          email,
          parsed.data.adminFullName,
          passwordHash,
          userTotpEnc,
          nowIso,
          totpCheck.matchedStep
        ),
      ...generatedCodes.map((rc) =>
        db
          .prepare(
            `INSERT INTO recovery_codes (id, user_id, code_hash, created_at)
             SELECT ?1, ?2, ?3, ?4
             WHERE EXISTS (SELECT 1 FROM firm_settings WHERE id = 'default' AND setup_step = 2 AND setup_completed_at = ?4)`
          )
          .bind(crypto.randomUUID(), userId, rc.hash, nowIso)
      ),
    ];

    const batchResults = await db.batch(batchStatements);
    if ((batchResults[0]?.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "Setup state changed concurrently; reload and retry" }, 409);
    }

    invalidateKeyRingCache();

    // Post-commit best-effort audit & session so a transient failure never hides the one-time recovery codes (L-c).
    const warnings: string[] = [];
    try {
      await appendAuditLog(c.env, {
        actorId: userId,
        actorRole: "sponsor_admin",
        action: "setup.completed",
        targetType: "firm_settings",
        targetId: "default",
        metadata: {
          canonicalDomain: firm.canonical_domain,
          keyVersion: 1,
        },
        bootstrapVersion: 1,
      });
    } catch {
      warnings.push("Initial audit entry could not be appended immediately; sign in and verify audit logs.");
    }

    try {
      const session = await createSession({
        env: c.env,
        userId,
        request: c.req.raw,
        ring,
        mfaVerified: true,
        stepUpMethod: "totp",
      });
      c.header("Set-Cookie", session.setCookie);
    } catch {
      warnings.push("Session creation failed after setup; please sign in on your canonical domain.");
    }

    return c.json(
      {
        ok: true,
        user: {
          id: userId,
          email,
          fullName: parsed.data.adminFullName,
          role: "sponsor_admin",
        },
        recoveryCodes: generatedCodes.map((r) => r.plaintext),
        warnings,
        reminders: [
          "Save these 10 single-use recovery codes offline now; they will not be shown again.",
          "Delete the SETUP_TOKEN Worker secret (`npx wrangler secret delete SETUP_TOKEN`).",
          "Set `\"workers_dev\": false` in wrangler.jsonc and commit.",
          "Turn Email Preview OFF in Cloudflare Email Service settings.",
        ],
      },
      201
    );
  });

  return router;
}
