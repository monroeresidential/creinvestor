import { Hono, type Context } from "hono";
import { z } from "zod";
import { decryptField } from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import {
  buildEmailOtpTemplate,
  buildPasswordChangedAlertTemplate,
  buildPasswordResetTemplate,
  buildTotpLockedAlertTemplate,
  sendDirectTransactionalEmail,
} from "@server/security/direct-email";
import { escapeHtmlText } from "@server/security/html-sanitize";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import {
  hashPassword,
  needsPasswordRehash,
  validatePasswordPolicy,
  verifyDummyPassword,
  verifyPassword,
} from "@server/security/password";
import {
  type AppVariables,
  allowedStepUpMethods,
  enforceManifestPolicy,
  hasSatisfiedPrimaryMfa,
  hasValidStepUp,
} from "@server/security/policy";
import {
  MAX_PENDING_MFA_ATTEMPTS,
  buildClearSessionCookie,
  createSession,
  generateOpaqueToken,
  isSponsorRole,
  revokeAllUserSessions,
  revokeSession,
  rotateSession,
  type UserRole,
} from "@server/security/sessions";
import {
  generateRecoveryCodes,
  generateSixDigitOtp,
  hashRecoveryCode,
  sha256Hex,
  verifyTotpCode,
} from "@server/security/totp";
import { resolveTurnstileConfig, verifyTurnstileToken } from "@server/security/turnstile";

const MAX_CONSECUTIVE_TOTP_FAILURES = 10; // NIST SP 800-63B §5.2.2 strict cap (H1)
const MAX_CONSECUTIVE_EMAIL_OTP_FAILURES = 10; // NIST SP 800-63B §5.2.2 OOB cap (L-d)
const EMAIL_OTP_LOCKOUT_MS = 60 * 60 * 1000; // 1 hour lockout after 10 consecutive Email-OTP failures

const loginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(128),
  turnstileToken: z.string().optional(),
});

const mfaVerifySchema = z.object({
  method: z.enum(["totp", "recovery_code"]),
  code: z.string().min(6).max(32),
});

const stepUpVerifySchema = z.object({
  method: z.enum(["totp", "email_otp"]),
  code: z.string().min(6).max(12),
});

const resetRequestSchema = z.object({
  email: z.string().email().max(254),
  turnstileToken: z.string().optional(),
});

const resetConfirmSchema = z.object({
  token: z.string().min(16).max(256),
  newPassword: z.string().min(12).max(128),
});

const inviteLookupSchema = z.object({
  token: z.string().min(16).max(256),
});

const inviteAcceptSchema = z.object({
  token: z.string().min(16).max(256),
  password: z.string().min(12).max(128),
  turnstileToken: z.string().optional(),
});

function runInBackground(
  c: Context<{ Bindings: Env; Variables: AppVariables }>,
  promise: Promise<unknown>
): void {
  const safe = promise.catch(() => {});
  try {
    c.executionCtx.waitUntil(safe);
  } catch {
    // In direct unit tests without ExecutionContext, keep promise safe without crashing.
    void safe;
  }
}

async function checkAuthLimiter(
  env: Env,
  bucketKey: string,
  softLimit = 5
): Promise<{ allowed: boolean; retryAfterMs: number; requireTurnstile: boolean }> {
  const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(bucketKey));
  const res = await stub.fetch("https://limiter/hit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ windowMs: 15 * 60 * 1000, softLimit, maxDelayMs: 30_000 }),
  });
  return (await res.json()) as {
    allowed: boolean;
    retryAfterMs: number;
    requireTurnstile: boolean;
  };
}

async function resetAuthLimiter(env: Env, bucketKey: string): Promise<void> {
  const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(bucketKey));
  await stub.fetch("https://limiter/reset", { method: "POST" });
}

async function loadFirmEmailAndTurnstile(env: Env) {
  const db = primaryDb(env.DB);
  return db
    .prepare(
      `SELECT firm_name, canonical_domain, sender_email, sender_name, turnstile_site_key, turnstile_secret_key_enc
       FROM firm_settings WHERE id = 'default'`
    )
    .first<{
      firm_name: string | null;
      canonical_domain: string | null;
      sender_email: string | null;
      sender_name: string | null;
      turnstile_site_key: string | null;
      turnstile_secret_key_enc: string | null;
    }>();
}

async function recordTotpFailure(options: {
  env: Env;
  userId: string;
  userEmail: string;
  userRole: UserRole;
  firm: {
    firm_name: string | null;
    sender_email: string | null;
    sender_name: string | null;
  } | null;
}): Promise<{ lockedNow: boolean; failedAttempts: number }> {
  const db = primaryDb(options.env.DB);
  const nowIso = new Date().toISOString();
  const updated = await db
    .prepare(
      `UPDATE users
       SET totp_failed_attempts = totp_failed_attempts + 1,
           totp_locked_at = CASE
             WHEN totp_failed_attempts + 1 >= ?1 AND totp_locked_at IS NULL THEN ?2
             ELSE totp_locked_at
           END,
           updated_at = ?2
       WHERE id = ?3
       RETURNING totp_failed_attempts, totp_locked_at`
    )
    .bind(MAX_CONSECUTIVE_TOTP_FAILURES, nowIso, options.userId)
    .first<{ totp_failed_attempts: number; totp_locked_at: string | null }>();

  const failedAttempts = updated?.totp_failed_attempts ?? 1;
  const lockedNow = failedAttempts === MAX_CONSECUTIVE_TOTP_FAILURES;

  if (lockedNow) {
    await appendAuditLog(options.env, {
      actorId: options.userId,
      actorRole: options.userRole,
      action: "auth.totp_locked",
      targetType: "user",
      targetId: options.userId,
      metadata: { failedAttempts },
    });
    const tmpl = buildTotpLockedAlertTemplate({
      firmName: options.firm?.firm_name ?? "CREInvestor",
    });
    await sendDirectTransactionalEmail(options.env, {
      fromEmail: options.firm?.sender_email ?? null,
      fromName: options.firm?.sender_name ?? options.firm?.firm_name ?? "CREInvestor",
      toEmail: options.userEmail,
      ...tmpl,
    });
  }

  return { lockedNow, failedAttempts };
}

export function createAuthRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.post("/login", enforceManifestPolicy("POST /api/auth/login"), async (c) => {
    const parsed = loginSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid login request" }, 400);
    }

    const email = parsed.data.email.trim().toLowerCase();
    const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
    const [ipHash, emailHash] = await Promise.all([
      sha256Hex(`ip:${ip}`),
      sha256Hex(`email:${email}`),
    ]);

    const [ipLimit, acctLimit] = await Promise.all([
      checkAuthLimiter(c.env, `login:ip:${ipHash}`, 8),
      checkAuthLimiter(c.env, `login:acct:${emailHash}`, 5),
    ]);
    if (!ipLimit.allowed || !acctLimit.allowed) {
      const retryMs = Math.max(ipLimit.retryAfterMs, acctLimit.retryAfterMs);
      c.header("Retry-After", String(Math.max(1, Math.ceil(retryMs / 1000))));
      return c.json({ error: "Too many login attempts; please wait before trying again" }, 429);
    }

    const keyState = await resolveKeyRingState(c.env);
    const ring =
      keyState.status === "ok" ||
      keyState.status === "rotation_unregistered" ||
      keyState.status === "rotation_pending" ||
      keyState.status === "rotation_in_progress"
        ? keyState.ring
        : null;

    const firm = await loadFirmEmailAndTurnstile(c.env);
    const tsConfig = await resolveTurnstileConfig({
      env: c.env,
      ring,
      firmSiteKey: firm?.turnstile_site_key ?? null,
      firmSecretKeyEnc: firm?.turnstile_secret_key_enc ?? null,
    });
    const tsCheck = await verifyTurnstileToken({
      request: c.req.raw,
      env: c.env,
      config: tsConfig,
      token: parsed.data.turnstileToken,
      expectedHostname: firm?.canonical_domain ?? null,
      expectedAction: "login",
    });
    if (!tsCheck.ok) {
      return c.json({ error: tsCheck.reason, code: "TURNSTILE_FAILED" }, 403);
    }

    const db = primaryDb(c.env.DB);
    const user = await db
      .prepare(
        `SELECT id, email, full_name, role, password_hash, totp_enabled, totp_locked_at, passkey_count, is_active
         FROM users WHERE email = ?1`
      )
      .bind(email)
      .first<{
        id: string;
        email: string;
        full_name: string;
        role: UserRole;
        password_hash: string;
        totp_enabled: number;
        totp_locked_at: string | null;
        passkey_count: number;
        is_active: number;
      }>();

    if (!user || user.is_active !== 1) {
      await verifyDummyPassword(parsed.data.password);
      return c.json({ error: "Invalid email or password" }, 401);
    }

    const validPassword = await verifyPassword(parsed.data.password, user.password_hash);
    if (!validPassword) {
      // Dispatch failed-login audit off the critical response path for uniform timing (M6).
      if (ring) {
        runInBackground(
          c,
          appendAuditLog(c.env, {
            actorId: user.id,
            actorRole: user.role,
            action: "auth.login_failed",
            targetType: "user",
            targetId: user.id,
            metadata: { reason: "invalid_password" },
          })
        );
      }
      return c.json({ error: "Invalid email or password" }, 401);
    }

    if (needsPasswordRehash(user.password_hash)) {
      const upgraded = await hashPassword(parsed.data.password);
      await db
        .prepare("UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(upgraded, new Date().toISOString(), user.id)
        .run();
    }

    await resetAuthLimiter(c.env, `login:acct:${emailHash}`);

    const requiresMfa =
      isSponsorRole(user.role) || user.totp_enabled === 1 || user.passkey_count > 0;
    const session = await createSession({
      env: c.env,
      userId: user.id,
      request: c.req.raw,
      ring,
      mfaVerified: !requiresMfa,
    });

    if (ring) {
      await appendAuditLog(c.env, {
        actorId: user.id,
        actorRole: user.role,
        action: requiresMfa ? "auth.login_password_mfa_pending" : "auth.login_success",
        targetType: "session",
        targetId: session.sessionId,
        metadata: { mfaRequired: requiresMfa },
      });
    }

    const allowedMfaMethods: string[] = [];
    if (requiresMfa) {
      if (user.passkey_count > 0) allowedMfaMethods.push("passkey");
      if (user.totp_enabled === 1) {
        if (!user.totp_locked_at) allowedMfaMethods.push("totp");
        allowedMfaMethods.push("recovery_code");
      }
    }

    c.header("Set-Cookie", session.setCookie);
    return c.json({
      ok: true,
      mfaRequired: requiresMfa,
      totpLocked: Boolean(user.totp_locked_at),
      allowedMfaMethods,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name,
        role: user.role,
      },
    });
  });

  // Pending-MFA verification ONLY (already-MFA-verified sessions must use /step-up/verify — H1)
  router.post(
    "/mfa/verify",
    enforceManifestPolicy("POST /api/auth/mfa/verify"),
    async (c) => {
      const principal = c.get("principal")!;
      if (principal.mfaVerifiedAt !== null) {
        return c.json(
          { error: "Session already completed MFA; use /api/auth/step-up/verify for step-up" },
          400
        );
      }

      const parsed = mfaVerifySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid MFA verification payload" }, 400);
      }

      const limiter = await checkAuthLimiter(c.env, `mfa:${principal.userId}`, 5);
      if (!limiter.allowed) {
        c.header("Retry-After", String(Math.max(1, Math.ceil(limiter.retryAfterMs / 1000))));
        return c.json({ error: "Too many MFA attempts; please wait briefly" }, 429);
      }

      const keyState = await resolveKeyRingState(c.env);
      if (
        keyState.status !== "ok" &&
        keyState.status !== "rotation_unregistered" &&
        keyState.status !== "rotation_pending" &&
        keyState.status !== "rotation_in_progress"
      ) {
        return c.json({ error: "Encryption key unavailable" }, 503);
      }

      const db = primaryDb(c.env.DB);
      const userRow = await db
        .prepare(
          "SELECT totp_secret_enc, totp_enabled, totp_last_used_step, totp_locked_at FROM users WHERE id = ?1"
        )
        .bind(principal.userId)
        .first<{
          totp_secret_enc: string | null;
          totp_enabled: number;
          totp_last_used_step: number | null;
          totp_locked_at: string | null;
        }>();

      if (!userRow || userRow.totp_enabled !== 1 || !userRow.totp_secret_enc) {
        return c.json({ error: "TOTP MFA is not enrolled for this account" }, 400);
      }

      if (parsed.data.method === "totp" && userRow.totp_locked_at !== null) {
        return c.json(
          {
            error:
              "TOTP is locked after repeated failed attempts; sign in with a single-use recovery code to unlock",
            code: "TOTP_LOCKED",
          },
          423
        );
      }

      // Atomically increment pending-session MFA attempt counter (cap = 5 per pending session — H1).
      const sessAttempt = await db
        .prepare(
          `UPDATE sessions
           SET mfa_attempts = mfa_attempts + 1
           WHERE id = ?1 AND revoked_at IS NULL AND mfa_attempts < ?2
           RETURNING mfa_attempts`
        )
        .bind(principal.sessionId, MAX_PENDING_MFA_ATTEMPTS)
        .first<{ mfa_attempts: number }>();

      if (!sessAttempt) {
        await revokeSession(c.env, principal.sessionId);
        c.header("Set-Cookie", buildClearSessionCookie(c.req.raw, c.env));
        return c.json(
          { error: "Pending MFA session exceeded attempt limit; please sign in again" },
          401
        );
      }

      let verified = false;
      const usedMethod = parsed.data.method;

      if (usedMethod === "totp") {
        const secretBase32 = await decryptField(keyState.ring, {
          table: "users",
          column: "totp_secret",
          rowId: principal.userId,
          ciphertext: userRow.totp_secret_enc,
        });
        const check = await verifyTotpCode({
          secretBase32,
          code: parsed.data.code,
          lastUsedStep: userRow.totp_last_used_step,
        });
        if (check.valid) {
          const updateRes = await db
            .prepare(
              `UPDATE users
               SET totp_last_used_step = ?1, totp_failed_attempts = 0, totp_locked_at = NULL, updated_at = ?2
               WHERE id = ?3 AND (totp_last_used_step IS NULL OR totp_last_used_step < ?1)`
            )
            .bind(check.matchedStep, new Date().toISOString(), principal.userId)
            .run();
          verified = (updateRes.meta?.changes ?? 0) === 1;
        }
      } else {
        const codeHash = await hashRecoveryCode(parsed.data.code);
        const rc = await db
          .prepare(
            "SELECT id FROM recovery_codes WHERE user_id = ?1 AND code_hash = ?2 AND used_at IS NULL"
          )
          .bind(principal.userId, codeHash)
          .first<{ id: string }>();
        if (rc) {
          const nowIso = new Date().toISOString();
          const consume = await db
            .prepare("UPDATE recovery_codes SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL")
            .bind(nowIso, rc.id)
            .run();
          if ((consume.meta?.changes ?? 0) === 1) {
            verified = true;
            // Recovery code unlocks TOTP lockout and resets consecutive failure count.
            await db
              .prepare(
                "UPDATE users SET totp_failed_attempts = 0, totp_locked_at = NULL, updated_at = ?1 WHERE id = ?2"
              )
              .bind(nowIso, principal.userId)
              .run();
          }
        }
      }

      if (!verified) {
        if (sessAttempt.mfa_attempts >= MAX_PENDING_MFA_ATTEMPTS) {
          await revokeSession(c.env, principal.sessionId);
          c.header("Set-Cookie", buildClearSessionCookie(c.req.raw, c.env));
        }

        let lockedNow = false;
        if (usedMethod === "totp") {
          const firm = await loadFirmEmailAndTurnstile(c.env);
          const lockRes = await recordTotpFailure({
            env: c.env,
            userId: principal.userId,
            userEmail: principal.email,
            userRole: principal.role,
            firm,
          });
          lockedNow = lockRes.lockedNow;
        }

        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "auth.mfa_failed",
          targetType: "user",
          targetId: principal.userId,
          metadata: { method: usedMethod, lockedNow },
        });

        if (lockedNow) {
          return c.json(
            {
              error:
                "TOTP is now locked after repeated failed attempts; use a single-use recovery code",
              code: "TOTP_LOCKED",
            },
            423
          );
        }
        return c.json({ error: "Invalid verification code" }, 401);
      }

      await resetAuthLimiter(c.env, `mfa:${principal.userId}`);

      // Upgrading from pending-MFA (10m) to full authenticated session (12h absolute).
      const rotated = await rotateSession({
        env: c.env,
        oldSessionId: principal.sessionId,
        userId: principal.userId,
        request: c.req.raw,
        ring: keyState.ring,
        mfaVerified: true,
        stepUpMethod: usedMethod === "totp" ? "totp" : null,
      });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.mfa_verified",
        targetType: "session",
        targetId: rotated.sessionId,
        metadata: { method: usedMethod },
      });

      c.header("Set-Cookie", rotated.setCookie);
      return c.json({ ok: true, mfaVerified: true, stepUpGranted: usedMethod === "totp" });
    }
  );

  // Email-OTP step-up request (ONLY permitted when user has NO TOTP or Passkey enrolled — P5-M3)
  router.post(
    "/step-up/request-email-otp",
    enforceManifestPolicy("POST /api/auth/step-up/request-email-otp"),
    async (c) => {
      const principal = c.get("principal")!;
      const allowed = allowedStepUpMethods(principal);
      if (!allowed.includes("email_otp")) {
        return c.json(
          {
            error:
              "Email OTP step-up is disabled because a stronger factor (TOTP or Passkey) is enrolled",
            code: "STRONGER_FACTOR_REQUIRED",
            allowedMethods: allowed,
          },
          403
        );
      }

      const limiter = await checkAuthLimiter(c.env, `otp_req:${principal.userId}`, 3);
      if (!limiter.allowed) {
        c.header("Retry-After", String(Math.max(1, Math.ceil(limiter.retryAfterMs / 1000))));
        return c.json({ error: "Too many OTP requests; wait before requesting another code" }, 429);
      }

      const db = primaryDb(c.env.DB);
      const otpLockRow = await db
        .prepare("SELECT email_otp_locked_until FROM users WHERE id = ?1")
        .bind(principal.userId)
        .first<{ email_otp_locked_until: string | null }>();
      if (
        otpLockRow?.email_otp_locked_until &&
        Date.parse(otpLockRow.email_otp_locked_until) > Date.now()
      ) {
        return c.json(
          {
            error: "Email OTP is temporarily locked due to repeated failed verification attempts",
            code: "EMAIL_OTP_LOCKED",
          },
          423
        );
      }

      const otp = generateSixDigitOtp();
      const tokenHash = await sha256Hex(`email_otp:${principal.userId}:${otp}`);
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + 10 * 60 * 1000).toISOString();

      await db.batch([
        db
          .prepare(
            "UPDATE auth_tokens SET used_at = ?1 WHERE user_id = ?2 AND purpose = 'email_otp_step_up' AND used_at IS NULL"
          )
          .bind(nowIso, principal.userId),
        db
          .prepare(
            `INSERT INTO auth_tokens (id, user_id, purpose, token_hash, expires_at, created_at)
             VALUES (?1, ?2, 'email_otp_step_up', ?3, ?4, ?5)`
          )
          .bind(crypto.randomUUID(), principal.userId, tokenHash, expiresIso, nowIso),
      ]);

      const firm = await loadFirmEmailAndTurnstile(c.env);
      const tmpl = buildEmailOtpTemplate({
        firmName: firm?.firm_name ?? "CREInvestor",
        code: otp,
        expiresMinutes: 10,
      });
      const emailRes = await sendDirectTransactionalEmail(c.env, {
        fromEmail: firm?.sender_email ?? null,
        fromName: firm?.sender_name ?? firm?.firm_name ?? "CREInvestor",
        toEmail: principal.email,
        ...tmpl,
      });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.step_up_otp_requested",
        targetType: "user",
        targetId: principal.userId,
        metadata: { emailSent: emailRes.sent, emailCode: emailRes.code ?? null },
      });

      if (!emailRes.sent) {
        return c.json(
          {
            error:
              "Unable to dispatch verification email; check Cloudflare Email Service domain onboarding",
            code: emailRes.code ?? "SEND_FAILED",
          },
          503
        );
      }

      return c.json({ ok: true, expiresInSeconds: 600 });
    }
  );

  // Step-up verification enforcing strongest enrolled factor + TOTP lockout + atomic OTP attempt limit (H1, L2, L6)
  router.post(
    "/step-up/verify",
    enforceManifestPolicy("POST /api/auth/step-up/verify"),
    async (c) => {
      const principal = c.get("principal")!;
      const parsed = stepUpVerifySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid step-up payload" }, 400);
      }

      const allowed = allowedStepUpMethods(principal);
      if (!allowed.includes(parsed.data.method)) {
        return c.json(
          {
            error:
              "Requested step-up method is not permitted for your enrolled security factors",
            code: "STRONGER_FACTOR_REQUIRED",
            allowedMethods: allowed,
          },
          403
        );
      }

      const limiter = await checkAuthLimiter(c.env, `stepup:${principal.userId}`, 5);
      if (!limiter.allowed) {
        c.header("Retry-After", String(Math.max(1, Math.ceil(limiter.retryAfterMs / 1000))));
        return c.json({ error: "Too many verification attempts" }, 429);
      }

      const keyState = await resolveKeyRingState(c.env);
      const ring =
        keyState.status === "ok" ||
        keyState.status === "rotation_unregistered" ||
        keyState.status === "rotation_pending" ||
        keyState.status === "rotation_in_progress"
          ? keyState.ring
          : null;

      const db = primaryDb(c.env.DB);
      let verified = false;

      if (parsed.data.method === "totp") {
        if (!ring) {
          return c.json({ error: "Encryption key unavailable" }, 503);
        }
        const userRow = await db
          .prepare(
            "SELECT totp_secret_enc, totp_last_used_step, totp_locked_at FROM users WHERE id = ?1"
          )
          .bind(principal.userId)
          .first<{
            totp_secret_enc: string | null;
            totp_last_used_step: number | null;
            totp_locked_at: string | null;
          }>();

        if (userRow?.totp_locked_at !== null) {
          return c.json(
            {
              error:
                "TOTP is locked after repeated failed attempts; sign in with a recovery code to unlock",
              code: "TOTP_LOCKED",
            },
            423
          );
        }

        if (userRow?.totp_secret_enc) {
          const secret = await decryptField(ring, {
            table: "users",
            column: "totp_secret",
            rowId: principal.userId,
            ciphertext: userRow.totp_secret_enc,
          });
          const check = await verifyTotpCode({
            secretBase32: secret,
            code: parsed.data.code,
            lastUsedStep: userRow.totp_last_used_step,
          });
          if (check.valid) {
            const upd = await db
              .prepare(
                `UPDATE users
                 SET totp_last_used_step = ?1, totp_failed_attempts = 0, totp_locked_at = NULL, updated_at = ?2
                 WHERE id = ?3 AND (totp_last_used_step IS NULL OR totp_last_used_step < ?1)`
              )
              .bind(check.matchedStep, new Date().toISOString(), principal.userId)
              .run();
            verified = (upd.meta?.changes ?? 0) === 1;
          }
        }
      } else {
        // Check consecutive Email-OTP lockout cap (L-d)
        const otpLockRow = await db
          .prepare("SELECT email_otp_locked_until FROM users WHERE id = ?1")
          .bind(principal.userId)
          .first<{ email_otp_locked_until: string | null }>();
        if (
          otpLockRow?.email_otp_locked_until &&
          Date.parse(otpLockRow.email_otp_locked_until) > Date.now()
        ) {
          return c.json(
            {
              error:
                "Email OTP is temporarily locked due to repeated failed verification attempts",
              code: "EMAIL_OTP_LOCKED",
            },
            423
          );
        }

        // Atomic attempt reservation BEFORE comparing hash prevents parallel guesses exceeding 5 (L6).
        const nowIso = new Date().toISOString();
        const candidateHash = await sha256Hex(
          `email_otp:${principal.userId}:${parsed.data.code.trim()}`
        );
        const tokenRow = await db
          .prepare(
            `UPDATE auth_tokens
             SET attempts = attempts + 1
             WHERE id = (
               SELECT id FROM auth_tokens
               WHERE user_id = ?1 AND purpose = 'email_otp_step_up' AND used_at IS NULL AND expires_at > ?2
               ORDER BY created_at DESC LIMIT 1
             )
               AND attempts < 5
               AND used_at IS NULL
             RETURNING id, token_hash`
          )
          .bind(principal.userId, nowIso)
          .first<{ id: string; token_hash: string }>();

        if (tokenRow && candidateHash === tokenRow.token_hash) {
          const consume = await db
            .prepare("UPDATE auth_tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL")
            .bind(nowIso, tokenRow.id)
            .run();
          if ((consume.meta?.changes ?? 0) === 1) {
            verified = true;
            await db
              .prepare(
                "UPDATE users SET email_otp_failed_attempts = 0, email_otp_locked_until = NULL, updated_at = ?1 WHERE id = ?2"
              )
              .bind(nowIso, principal.userId)
              .run();
          }
        }
      }

      if (!verified) {
        let lockedNow = false;
        if (parsed.data.method === "totp") {
          const firm = await loadFirmEmailAndTurnstile(c.env);
          const lockRes = await recordTotpFailure({
            env: c.env,
            userId: principal.userId,
            userEmail: principal.email,
            userRole: principal.role,
            firm,
          });
          lockedNow = lockRes.lockedNow;
        } else {
          const nowMs = Date.now();
          const nowIso = new Date(nowMs).toISOString();
          const lockUntilIso = new Date(nowMs + EMAIL_OTP_LOCKOUT_MS).toISOString();
          const upd = await db
            .prepare(
              `UPDATE users
               SET email_otp_failed_attempts = email_otp_failed_attempts + 1,
                   email_otp_locked_until = CASE
                     WHEN email_otp_failed_attempts + 1 >= ?1 THEN ?2
                     ELSE email_otp_locked_until
                   END,
                   updated_at = ?3
               WHERE id = ?4
               RETURNING email_otp_failed_attempts`
            )
            .bind(MAX_CONSECUTIVE_EMAIL_OTP_FAILURES, lockUntilIso, nowIso, principal.userId)
            .first<{ email_otp_failed_attempts: number }>();
          if ((upd?.email_otp_failed_attempts ?? 0) >= MAX_CONSECUTIVE_EMAIL_OTP_FAILURES) {
            lockedNow = true;
            await appendAuditLog(c.env, {
              actorId: principal.userId,
              actorRole: principal.role,
              action: "auth.email_otp_locked",
              targetType: "user",
              targetId: principal.userId,
              metadata: { failedAttempts: upd?.email_otp_failed_attempts ?? 0 },
            });
          }
        }

        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "auth.step_up_failed",
          targetType: "user",
          targetId: principal.userId,
          metadata: { method: parsed.data.method, lockedNow },
        });

        if (lockedNow) {
          return c.json(
            {
              error:
                parsed.data.method === "totp"
                  ? "TOTP is now locked after repeated failed attempts; sign in with a recovery code"
                  : "Email OTP is temporarily locked after repeated failed attempts",
              code: parsed.data.method === "totp" ? "TOTP_LOCKED" : "EMAIL_OTP_LOCKED",
            },
            423
          );
        }
        return c.json({ error: "Invalid or expired verification code" }, 401);
      }

      await resetAuthLimiter(c.env, `stepup:${principal.userId}`);

      // Preserve original absolute_expires_at so step-up rotations cannot extend sessions indefinitely (L2).
      const rotated = await rotateSession({
        env: c.env,
        oldSessionId: principal.sessionId,
        userId: principal.userId,
        request: c.req.raw,
        ring,
        mfaVerified: true,
        stepUpMethod: parsed.data.method,
        preserveAbsoluteExpiresAt: principal.absoluteExpiresAt,
      });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.step_up_verified",
        targetType: "session",
        targetId: rotated.sessionId,
        metadata: { method: parsed.data.method },
      });

      c.header("Set-Cookie", rotated.setCookie);
      return c.json({ ok: true, stepUpMethod: parsed.data.method });
    }
  );

  // Password reset request: per-IP + per-account limit (L5) + background dispatch for uniform timing (M6)
  router.post(
    "/password-reset/request",
    enforceManifestPolicy("POST /api/auth/password-reset/request"),
    async (c) => {
      const parsed = resetRequestSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid password reset request" }, 400);
      }

      const email = parsed.data.email.trim().toLowerCase();
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const [ipHash, emailHash] = await Promise.all([
        sha256Hex(`ip:${ip}`),
        sha256Hex(`email:${email}`),
      ]);

      const [ipLimit, acctLimit] = await Promise.all([
        checkAuthLimiter(c.env, `pwreset:ip:${ipHash}`, 5),
        checkAuthLimiter(c.env, `pwreset:acct:${emailHash}`, 3),
      ]);
      if (!ipLimit.allowed || !acctLimit.allowed) {
        const retryMs = Math.max(ipLimit.retryAfterMs, acctLimit.retryAfterMs);
        c.header("Retry-After", String(Math.max(1, Math.ceil(retryMs / 1000))));
        return c.json({ error: "Too many reset requests" }, 429);
      }

      const keyState = await resolveKeyRingState(c.env);
      const ring =
        keyState.status === "ok" ||
        keyState.status === "rotation_unregistered" ||
        keyState.status === "rotation_pending" ||
        keyState.status === "rotation_in_progress"
          ? keyState.ring
          : null;

      const firm = await loadFirmEmailAndTurnstile(c.env);
      const tsConfig = await resolveTurnstileConfig({
        env: c.env,
        ring,
        firmSiteKey: firm?.turnstile_site_key ?? null,
        firmSecretKeyEnc: firm?.turnstile_secret_key_enc ?? null,
      });
      const tsCheck = await verifyTurnstileToken({
        request: c.req.raw,
        env: c.env,
        config: tsConfig,
        token: parsed.data.turnstileToken,
        expectedHostname: firm?.canonical_domain ?? null,
        expectedAction: "password_reset",
      });
      if (!tsCheck.ok) {
        return c.json({ error: tsCheck.reason, code: "TURNSTILE_FAILED" }, 403);
      }

      const dispatchWork = (async () => {
        const db = primaryDb(c.env.DB);
        const user = await db
          .prepare("SELECT id, email, role, is_active FROM users WHERE email = ?1")
          .bind(email)
          .first<{ id: string; email: string; role: UserRole; is_active: number }>();

        if (!user || user.is_active !== 1 || !firm?.canonical_domain) {
          return;
        }

        const rawToken = generateOpaqueToken();
        const tokenHash = await sha256Hex(`pwreset:${rawToken}`);
        const nowIso = new Date().toISOString();
        const expiresIso = new Date(Date.now() + 60 * 60 * 1000).toISOString();

        await db.batch([
          db
            .prepare(
              "UPDATE auth_tokens SET used_at = ?1 WHERE user_id = ?2 AND purpose = 'password_reset' AND used_at IS NULL"
            )
            .bind(nowIso, user.id),
          db
            .prepare(
              `INSERT INTO auth_tokens (id, user_id, purpose, token_hash, expires_at, created_at)
               VALUES (?1, ?2, 'password_reset', ?3, ?4, ?5)`
            )
            .bind(crypto.randomUUID(), user.id, tokenHash, expiresIso, nowIso),
        ]);

        const tmpl = buildPasswordResetTemplate({
          firmName: firm.firm_name ?? "CREInvestor",
          canonicalDomain: firm.canonical_domain,
          rawToken,
          expiresMinutes: 60,
        });
        await sendDirectTransactionalEmail(c.env, {
          fromEmail: firm.sender_email ?? null,
          fromName: firm.sender_name ?? firm.firm_name ?? "CREInvestor",
          toEmail: user.email,
          ...tmpl,
        });

        if (ring) {
          await appendAuditLog(c.env, {
            actorId: user.id,
            actorRole: user.role,
            action: "auth.password_reset_requested",
            targetType: "user",
            targetId: user.id,
            metadata: null,
          });
        }
      })();

      runInBackground(c, dispatchWork);

      return c.json({
        ok: true,
        message: "If an account exists for that email, a password reset link has been sent.",
      });
    }
  );

  // Password reset confirm: audit intent first (M8), atomic consume + password update, revokes all sessions, emails alert (L5), NEVER disables MFA!
  router.post(
    "/password-reset/confirm",
    enforceManifestPolicy("POST /api/auth/password-reset/confirm"),
    async (c) => {
      const parsed = resetConfirmSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid password reset confirmation payload" }, 400);
      }

      const pwErr = validatePasswordPolicy(parsed.data.newPassword);
      if (pwErr) {
        return c.json({ error: pwErr }, 400);
      }

      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipLimit = await checkAuthLimiter(c.env, `pwreset_confirm:ip:${await sha256Hex(ip)}`, 5);
      if (!ipLimit.allowed) {
        c.header("Retry-After", String(Math.max(1, Math.ceil(ipLimit.retryAfterMs / 1000))));
        return c.json({ error: "Too many reset attempts" }, 429);
      }

      const tokenHash = await sha256Hex(`pwreset:${parsed.data.token}`);
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const tokenRow = await db
        .prepare(
          `SELECT t.id, t.user_id, t.expires_at, u.email, u.role, u.is_active
           FROM auth_tokens t
           INNER JOIN users u ON u.id = t.user_id
           WHERE t.token_hash = ?1 AND t.purpose = 'password_reset' AND t.used_at IS NULL`
        )
        .bind(tokenHash)
        .first<{
          id: string;
          user_id: string;
          expires_at: string;
          email: string;
          role: UserRole;
          is_active: number;
        }>();

      if (!tokenRow || tokenRow.is_active !== 1 || Date.parse(tokenRow.expires_at) <= Date.now()) {
        return c.json({ error: "Reset token is invalid or expired" }, 400);
      }

      // Write audit intent BEFORE mutating password, then record completion outcome after batch succeeds (M8 & Nit).
      await appendAuditLog(c.env, {
        actorId: tokenRow.user_id,
        actorRole: tokenRow.role,
        action: "auth.password_reset_attempted",
        targetType: "user",
        targetId: tokenRow.user_id,
        metadata: { tokenId: tokenRow.id },
      });

      const newHash = await hashPassword(parsed.data.newPassword);
      const batchRes = await db.batch([
        db
          .prepare("UPDATE auth_tokens SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL")
          .bind(nowIso, tokenRow.id),
        db
          .prepare(
            `UPDATE users SET password_hash = ?1, updated_at = ?2
             WHERE id = ?3 AND EXISTS (SELECT 1 FROM auth_tokens WHERE id = ?4 AND used_at = ?2)`
          )
          .bind(newHash, nowIso, tokenRow.user_id, tokenRow.id),
      ]);

      if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Reset token has already been used" }, 400);
      }

      await revokeAllUserSessions(c.env, tokenRow.user_id);

      await appendAuditLog(c.env, {
        actorId: tokenRow.user_id,
        actorRole: tokenRow.role,
        action: "auth.password_reset_completed",
        targetType: "user",
        targetId: tokenRow.user_id,
        metadata: { sessionsRevoked: true, mfaPreserved: true },
      });

      const firm = await loadFirmEmailAndTurnstile(c.env);
      const alertTmpl = buildPasswordChangedAlertTemplate({
        firmName: firm?.firm_name ?? "CREInvestor",
      });
      runInBackground(
        c,
        sendDirectTransactionalEmail(c.env, {
          fromEmail: firm?.sender_email ?? null,
          fromName: firm?.sender_name ?? firm?.firm_name ?? "CREInvestor",
          toEmail: tokenRow.email,
          ...alertTmpl,
        })
      );

      return c.json({ ok: true });
    }
  );

  // Step-up gated regeneration of 10 fresh single-use recovery codes (L-c)
  router.post(
    "/recovery-codes/regenerate",
    enforceManifestPolicy("POST /api/auth/recovery-codes/regenerate"),
    async (c) => {
      const principal = c.get("principal")!;
      if (!principal.totpEnabled) {
        return c.json({ error: "TOTP MFA must be enrolled before generating recovery codes" }, 400);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.recovery_codes_regenerated",
        targetType: "user",
        targetId: principal.userId,
        metadata: { count: 10 },
      });

      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();
      const freshCodes = await generateRecoveryCodes(10);
      await db.batch([
        db
          .prepare("UPDATE recovery_codes SET used_at = ?1 WHERE user_id = ?2 AND used_at IS NULL")
          .bind(nowIso, principal.userId),
        ...freshCodes.map((rc) =>
          db
            .prepare(
              "INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?1, ?2, ?3, ?4)"
            )
            .bind(crypto.randomUUID(), principal.userId, rc.hash, nowIso)
        ),
      ]);

      return c.json({ ok: true, recoveryCodes: freshCodes.map((r) => r.plaintext) });
    }
  );

  // Single-use #token= LP portal invite lookup & acceptance (Plan v5 Commit 5)
  router.post(
    "/invite/lookup",
    enforceManifestPolicy("POST /api/auth/invite/lookup"),
    async (c) => {
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipHash = await sha256Hex(`invite:ip:${ip}`);
      const ipLimit = await checkAuthLimiter(c.env, `invite:ip:${ipHash}`, 20);
      if (!ipLimit.allowed) {
        return c.json({ error: "Too many invite requests" }, 429);
      }

      const parsed = inviteLookupSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid invite token" }, 400);
      }

      const tokenHash = await sha256Hex(`invite:${parsed.data.token}`);
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const row = await db
        .prepare(
          `SELECT i.id, i.email, c.full_name, f.firm_name
           FROM investor_invites i
           INNER JOIN contacts c ON c.id = i.contact_id
           LEFT JOIN firm_settings f ON f.id = 'default'
           WHERE i.token_hash = ?1
             AND i.accepted_at IS NULL
             AND i.revoked_at IS NULL
             AND i.expires_at > ?2
             AND c.user_id IS NULL
             AND LOWER(c.email) = LOWER(i.email)`
        )
        .bind(tokenHash, nowIso)
        .first<{ id: string; email: string; full_name: string; firm_name: string | null }>();

      if (!row) {
        return c.json({ error: "Invite link is invalid or expired" }, 404);
      }
      return c.json({
        ok: true,
        email: row.email,
        fullName: row.full_name,
        firmName: row.firm_name ?? "CREInvestor",
      });
    }
  );

  router.post(
    "/invite/accept",
    enforceManifestPolicy("POST /api/auth/invite/accept"),
    async (c) => {
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipHash = await sha256Hex(`invite:ip:${ip}`);
      const ipLimit = await checkAuthLimiter(c.env, `invite:ip:${ipHash}`, 10);
      if (!ipLimit.allowed) {
        return c.json({ error: "Too many invite acceptance attempts" }, 429);
      }

      const parsed = inviteAcceptSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json(
          { error: "Provide a valid invite token and a password of at least 12 characters" },
          400
        );
      }

      const keyState = await resolveKeyRingState(c.env);
      const ring =
        keyState.status === "ok" ||
        keyState.status === "rotation_unregistered" ||
        keyState.status === "rotation_pending" ||
        keyState.status === "rotation_in_progress"
          ? keyState.ring
          : null;

      const firm = await loadFirmEmailAndTurnstile(c.env);
      const tsConfig = await resolveTurnstileConfig({
        env: c.env,
        ring,
        firmSiteKey: firm?.turnstile_site_key ?? null,
        firmSecretKeyEnc: firm?.turnstile_secret_key_enc ?? null,
      });
      const tsCheck = await verifyTurnstileToken({
        request: c.req.raw,
        env: c.env,
        config: tsConfig,
        token: parsed.data.turnstileToken,
        expectedHostname: firm?.canonical_domain ?? null,
        expectedAction: "invite_accept",
      });
      if (!tsCheck.ok) {
        return c.json({ error: tsCheck.reason, code: "TURNSTILE_FAILED" }, 403);
      }

      const tokenHash = await sha256Hex(`invite:${parsed.data.token}`);
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const invite = await db
        .prepare(
          `SELECT i.id, i.contact_id, i.email, c.full_name, c.user_id
           FROM investor_invites i
           INNER JOIN contacts c ON c.id = i.contact_id
           WHERE i.token_hash = ?1
             AND i.accepted_at IS NULL
             AND i.revoked_at IS NULL
             AND i.expires_at > ?2
             AND LOWER(c.email) = LOWER(i.email)`
        )
        .bind(tokenHash, nowIso)
        .first<{
          id: string;
          contact_id: string;
          email: string;
          full_name: string;
          user_id: string | null;
        }>();

      if (!invite) {
        return c.json({ error: "Invite link is invalid or expired" }, 400);
      }
      if (invite.user_id) {
        return c.json({ error: "This contact is already linked to a portal account" }, 409);
      }

      const passwordHash = await hashPassword(parsed.data.password);
      const newUserId = crypto.randomUUID();

      // Atomic batch guarded by `accepted_at = ?1` AND `LOWER(c.email) = LOWER(i.email)` (M1).
      let batchRes;
      try {
        batchRes = await db.batch([
          db
            .prepare(
              `UPDATE investor_invites
               SET accepted_at = ?1
               WHERE id = ?2
                 AND accepted_at IS NULL
                 AND revoked_at IS NULL
                 AND expires_at > ?1
                 AND EXISTS (
                   SELECT 1 FROM contacts c
                   WHERE c.id = investor_invites.contact_id
                     AND c.user_id IS NULL
                     AND LOWER(c.email) = LOWER(investor_invites.email)
                 )`
            )
            .bind(nowIso, invite.id),
          db
            .prepare(
              `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, email_verified_at, is_active, created_at, updated_at)
               SELECT ?1, ?2, ?3, 'investor', ?4, 0, ?5, 1, ?5, ?5
               WHERE EXISTS (SELECT 1 FROM investor_invites WHERE id = ?6 AND accepted_at = ?5)`
            )
            .bind(newUserId, invite.email.toLowerCase(), invite.full_name, passwordHash, nowIso, invite.id),
          db
            .prepare(
              `UPDATE contacts
               SET user_id = ?1, updated_at = ?2
               WHERE id = ?3 AND user_id IS NULL AND LOWER(email) = LOWER(?4)
                 AND EXISTS (SELECT 1 FROM investor_invites WHERE id = ?5 AND accepted_at = ?2)`
            )
            .bind(newUserId, nowIso, invite.contact_id, invite.email, invite.id),
        ]);
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "An account with this email already exists" }, 409);
        }
        throw err;
      }

      if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Invite has already been used" }, 409);
      }

      const session = await createSession({
        env: c.env,
        userId: newUserId,
        request: c.req.raw,
        ring,
        mfaVerified: true,
      });

      await appendAuditLog(c.env, {
        actorId: newUserId,
        actorRole: "investor",
        action: "auth.invite_accepted",
        targetType: "contact",
        targetId: invite.contact_id,
        metadata: { inviteId: invite.id },
      }).catch(() => {});

      c.header("Set-Cookie", session.setCookie);
      return c.json(
        {
          ok: true,
          user: {
            id: newUserId,
            email: invite.email.toLowerCase(),
            fullName: invite.full_name,
            role: "investor",
          },
        },
        201
      );
    }
  );

  router.post("/logout", enforceManifestPolicy("POST /api/auth/logout"), async (c) => {
    const principal = c.get("principal")!;
    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "auth.logout",
      targetType: "session",
      targetId: principal.sessionId,
      metadata: null,
    });
    await revokeSession(c.env, principal.sessionId);
    c.header("Set-Cookie", buildClearSessionCookie(c.req.raw, c.env));
    return c.json({ ok: true });
  });

  router.get("/me", enforceManifestPolicy("GET /api/auth/me"), async (c) => {
    const principal = c.get("principal")!;
    return c.json({
      user: {
        id: principal.userId,
        email: principal.email,
        fullName: principal.fullName,
        role: principal.role,
        totpEnabled: principal.totpEnabled,
        totpLocked: Boolean(principal.totpLockedAt),
        passkeyCount: principal.passkeyCount,
      },
      mfaVerified: hasSatisfiedPrimaryMfa(principal),
      stepUpValid: hasValidStepUp(principal),
      allowedStepUpMethods: allowedStepUpMethods(principal),
    });
  });

  // ─────────────────────── Commit 7: Active Sessions Management ───────────────────────

  router.get("/sessions", enforceManifestPolicy("GET /api/auth/sessions"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);
    const nowIso = new Date().toISOString();
    const { results } = await db
      .prepare(
        `SELECT id, user_agent, last_seen_at, idle_expires_at, absolute_expires_at, created_at, step_up_method
         FROM sessions
         WHERE user_id = ?1 AND revoked_at IS NULL AND idle_expires_at > ?2 AND absolute_expires_at > ?2
         ORDER BY last_seen_at DESC LIMIT 50`
      )
      .bind(principal.userId, nowIso)
      .all<{
        id: string;
        user_agent: string | null;
        last_seen_at: string;
        idle_expires_at: string;
        absolute_expires_at: string;
        created_at: string;
        step_up_method: string | null;
      }>();

    return c.json({
      sessions: results.map((s) => ({
        id: s.id,
        userAgent: s.user_agent,
        lastSeenAt: s.last_seen_at,
        idleExpiresAt: s.idle_expires_at,
        absoluteExpiresAt: s.absolute_expires_at,
        createdAt: s.created_at,
        stepUpMethod: s.step_up_method,
        isCurrent: s.id === principal.sessionId,
      })),
    });
  });

  router.delete("/sessions/:id", enforceManifestPolicy("DELETE /api/auth/sessions/:id"), async (c) => {
    const principal = c.get("principal")!;
    const targetSessionId = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const nowIso = new Date().toISOString();

    const res = await db
      .prepare(
        "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL"
      )
      .bind(nowIso, targetSessionId, principal.userId)
      .run();
    if ((res.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "Active session not found" }, 404);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "auth.session_revoked",
      targetType: "session",
      targetId: targetSessionId,
      metadata: { isCurrent: targetSessionId === principal.sessionId },
    });

    if (targetSessionId === principal.sessionId) {
      c.header("Set-Cookie", buildClearSessionCookie(c.req.raw, c.env));
    }
    return c.json({ ok: true });
  });

  router.post(
    "/sessions/revoke-others",
    enforceManifestPolicy("POST /api/auth/sessions/revoke-others"),
    async (c) => {
      const principal = c.get("principal")!;
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const res = await db
        .prepare(
          "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND id != ?3 AND revoked_at IS NULL"
        )
        .bind(nowIso, principal.userId, principal.sessionId)
        .run();

      const revokedCount = res.meta?.changes ?? 0;
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.other_sessions_revoked",
        targetType: "user",
        targetId: principal.userId,
        metadata: { revokedCount },
      });

      return c.json({ ok: true, revokedCount });
    }
  );

  // ─────────────────────── Commit 7: Dual-Confirmed Email Changes (#token=) ───────────────────────

  const emailChangeReqSchema = z.object({
    newEmail: z.string().trim().email().max(254),
  });
  const emailChangeConfirmSchema = z.object({
    token: z.string().min(16).max(256),
  });

  // Requires fresh step-up; sends TWO separate #token= links to BOTH old email AND new email!
  router.post(
    "/email-change/request",
    enforceManifestPolicy("POST /api/auth/email-change/request"),
    async (c) => {
      const principal = c.get("principal")!;
      const parsed = emailChangeReqSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Valid newEmail address is required" }, 400);
      }

      const newEmail = parsed.data.newEmail.toLowerCase();
      const oldEmail = principal.email.toLowerCase();
      if (newEmail === oldEmail) {
        return c.json({ error: "New email must differ from your current email" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const [userConflict, contactConflict] = await Promise.all([
        db
          .prepare("SELECT id FROM users WHERE LOWER(email) = ?1")
          .bind(newEmail)
          .first<{ id: string }>(),
        db
          .prepare("SELECT id FROM contacts WHERE LOWER(email) = ?1 AND (user_id IS NULL OR user_id != ?2)")
          .bind(newEmail, principal.userId)
          .first<{ id: string }>(),
      ]);
      if (userConflict || contactConflict) {
        return c.json({ error: "That email address is already in use" }, 409);
      }

      const firm = await db
        .prepare(
          "SELECT firm_name, canonical_domain, sender_email, sender_name FROM firm_settings WHERE id = 'default'"
        )
        .first<{
          firm_name: string | null;
          canonical_domain: string | null;
          sender_email: string | null;
          sender_name: string | null;
        }>();
      if (!firm?.canonical_domain || !firm.sender_email) {
        return c.json({ error: "Firm email sending is not configured" }, 503);
      }

      const reqId = crypto.randomUUID();
      const oldRawToken = generateOpaqueToken();
      const newRawToken = generateOpaqueToken();
      const [oldTokenHash, newTokenHash] = await Promise.all([
        sha256Hex(`email_change:old:${oldRawToken}`),
        sha256Hex(`email_change:new:${newRawToken}`),
      ]);
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + 60 * 60 * 1000).toISOString(); // 60 minutes

      await db.batch([
        db
          .prepare("DELETE FROM email_change_requests WHERE user_id = ?1 AND completed_at IS NULL")
          .bind(principal.userId),
        db
          .prepare(
            `INSERT INTO email_change_requests (
               id, user_id, old_email, new_email, old_token_hash, new_token_hash, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
          )
          .bind(reqId, principal.userId, oldEmail, newEmail, oldTokenHash, newTokenHash, expiresIso, nowIso),
      ]);

      const firmName = firm.firm_name ?? "CREInvestor";
      const oldConfirmUrl = `https://${firm.canonical_domain}/confirm-email-change#token=${encodeURIComponent(
        oldRawToken
      )}`;
      const newConfirmUrl = `https://${firm.canonical_domain}/confirm-email-change#token=${encodeURIComponent(
        newRawToken
      )}`;

      await Promise.all([
        sendDirectTransactionalEmail(c.env, {
          fromEmail: firm.sender_email,
          fromName: firm.sender_name ?? firmName,
          toEmail: oldEmail,
          subject: `${firmName}: Confirm email address change (current email)`,
          text: `A request was made to change your ${firmName} email address from ${oldEmail} to ${newEmail}.\n\nBoth your current email AND your new email must confirm this change.\nConfirm from your current email (valid 60 min):\n${oldConfirmUrl}`,
          html: `<p>A request was made to change your <strong>${escapeHtmlText(firmName)}</strong> email address to <strong>${escapeHtmlText(newEmail)}</strong>.</p><p>Both your current email and new email must confirm.</p><p><a href="${escapeHtmlText(oldConfirmUrl)}">Confirm from current email</a></p>`,
        }),
        sendDirectTransactionalEmail(c.env, {
          fromEmail: firm.sender_email,
          fromName: firm.sender_name ?? firmName,
          toEmail: newEmail,
          subject: `${firmName}: Confirm email address change (new email)`,
          text: `Confirm your new ${firmName} email address (${newEmail}). Both your current and new email addresses must confirm before the change takes effect.\n\nConfirm new email (valid 60 min):\n${newConfirmUrl}`,
          html: `<p>Confirm your new <strong>${escapeHtmlText(firmName)}</strong> email address.</p><p><a href="${escapeHtmlText(newConfirmUrl)}">Confirm new email address</a></p>`,
        }),
      ]);

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.email_change_requested",
        targetType: "user",
        targetId: principal.userId,
        metadata: { requestId: reqId },
      });

      return c.json({
        ok: true,
        requestId: reqId,
        message: "Confirmation links sent to both your current and new email addresses.",
      });
    }
  );

  // Confirm either side of a dual-confirmed email change; applies atomically ONLY when BOTH sides confirm!
  router.post(
    "/email-change/confirm",
    enforceManifestPolicy("POST /api/auth/email-change/confirm"),
    async (c) => {
      const parsed = emailChangeConfirmSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid email change confirmation token" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();
      const [oldHash, newHash] = await Promise.all([
        sha256Hex(`email_change:old:${parsed.data.token}`),
        sha256Hex(`email_change:new:${parsed.data.token}`),
      ]);

      const reqRow = await db
        .prepare(
          `SELECT id, user_id, old_email, new_email, old_token_hash, new_token_hash,
                  old_confirmed_at, new_confirmed_at, completed_at, expires_at
           FROM email_change_requests
           WHERE (old_token_hash = ?1 OR new_token_hash = ?2)
             AND completed_at IS NULL AND expires_at > ?3`
        )
        .bind(oldHash, newHash, nowIso)
        .first<{
          id: string;
          user_id: string;
          old_email: string;
          new_email: string;
          old_token_hash: string;
          new_token_hash: string;
          old_confirmed_at: string | null;
          new_confirmed_at: string | null;
          completed_at: string | null;
          expires_at: string;
        }>();

      if (!reqRow) {
        return c.json({ error: "Email change confirmation link is invalid or expired" }, 404);
      }

      const isOldSide = reqRow.old_token_hash === oldHash;
      if (isOldSide && !reqRow.old_confirmed_at) {
        await db
          .prepare("UPDATE email_change_requests SET old_confirmed_at = ?1 WHERE id = ?2 AND old_confirmed_at IS NULL")
          .bind(nowIso, reqRow.id)
          .run();
      } else if (!isOldSide && !reqRow.new_confirmed_at) {
        await db
          .prepare("UPDATE email_change_requests SET new_confirmed_at = ?1 WHERE id = ?2 AND new_confirmed_at IS NULL")
          .bind(nowIso, reqRow.id)
          .run();
      }

      const refreshed = await db
        .prepare(
          `SELECT id, user_id, old_email, new_email, old_confirmed_at, new_confirmed_at, completed_at
           FROM email_change_requests WHERE id = ?1`
        )
        .bind(reqRow.id)
        .first<{
          id: string;
          user_id: string;
          old_email: string;
          new_email: string;
          old_confirmed_at: string | null;
          new_confirmed_at: string | null;
          completed_at: string | null;
        }>();

      if (!refreshed || refreshed.completed_at !== null) {
        return c.json({ ok: true, completed: true });
      }

      if (!refreshed.old_confirmed_at || !refreshed.new_confirmed_at) {
        return c.json({
          ok: true,
          completed: false,
          confirmedSide: isOldSide ? "old_email" : "new_email",
          remainingSide: isOldSide ? "new_email" : "old_email",
        });
      }

      // BOTH sides confirmed -> atomically complete email change ONLY if users.email still equals old_email (M3)!
      // Downstream contacts/invites/sessions updates strictly require users.email = new_email so a stale request
      // after an admin-assisted change can NEVER rewrite contacts.email or revoke sessions!
      const userRoleRow = await db
        .prepare("SELECT role FROM users WHERE id = ?1")
        .bind(refreshed.user_id)
        .first<{ role: string }>();

      try {
        const batchRes = await db.batch([
          db
            .prepare(
              `UPDATE email_change_requests
               SET completed_at = ?1
               WHERE id = ?2 AND completed_at IS NULL AND old_confirmed_at IS NOT NULL AND new_confirmed_at IS NOT NULL
                 AND EXISTS (SELECT 1 FROM users WHERE id = ?3 AND LOWER(email) = LOWER(?4))`
            )
            .bind(nowIso, refreshed.id, refreshed.user_id, refreshed.old_email),
          db
            .prepare(
              `UPDATE users
               SET email = ?1, email_verified_at = ?2, updated_at = ?2
               WHERE id = ?3 AND LOWER(email) = LOWER(?4)
                 AND EXISTS (SELECT 1 FROM email_change_requests WHERE id = ?5 AND completed_at = ?2)`
            )
            .bind(refreshed.new_email, nowIso, refreshed.user_id, refreshed.old_email, refreshed.id),
          db
            .prepare(
              `UPDATE contacts
               SET email = ?1, updated_at = ?2
               WHERE user_id = ?3
                 AND EXISTS (SELECT 1 FROM email_change_requests WHERE id = ?4 AND completed_at = ?2)
                 AND EXISTS (SELECT 1 FROM users WHERE id = ?3 AND LOWER(email) = LOWER(?1))`
            )
            .bind(refreshed.new_email, nowIso, refreshed.user_id, refreshed.id),
          db
            .prepare(
              `UPDATE investor_invites
               SET revoked_at = ?1
               WHERE contact_id IN (SELECT id FROM contacts WHERE user_id = ?2)
                 AND accepted_at IS NULL AND revoked_at IS NULL
                 AND EXISTS (SELECT 1 FROM email_change_requests WHERE id = ?3 AND completed_at = ?1)
                 AND EXISTS (SELECT 1 FROM users WHERE id = ?2 AND LOWER(email) = LOWER(?4))`
            )
            .bind(nowIso, refreshed.user_id, refreshed.id, refreshed.new_email),
          db
            .prepare(
              `UPDATE sessions
               SET revoked_at = ?1
               WHERE user_id = ?2 AND revoked_at IS NULL
                 AND EXISTS (SELECT 1 FROM email_change_requests WHERE id = ?3 AND completed_at = ?1)
                 AND EXISTS (SELECT 1 FROM users WHERE id = ?2 AND LOWER(email) = LOWER(?4))`
            )
            .bind(nowIso, refreshed.user_id, refreshed.id, refreshed.new_email),
        ]);
        if ((batchRes[0]?.meta?.changes ?? 0) !== 1 || (batchRes[1]?.meta?.changes ?? 0) !== 1) {
          return c.json(
            { error: "Email address was already changed; this confirmation link is no longer valid" },
            409
          );
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "New email address is already in use by another account" }, 409);
        }
        throw err;
      }

      await appendAuditLog(c.env, {
        actorId: refreshed.user_id,
        actorRole: userRoleRow?.role ?? "investor",
        action: "auth.email_changed_dual_confirmed",
        targetType: "user",
        targetId: refreshed.user_id,
        metadata: { requestId: refreshed.id },
      }).catch(() => {});

      return c.json({
        ok: true,
        completed: true,
        message: "Email address updated. Please sign in again with your new email address.",
      });
    }
  );

  return router;
}
