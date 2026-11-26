import { Hono } from "hono";
import { z } from "zod";
import { randomBytes } from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { createSession, rotateSession } from "@server/security/sessions";
import { sha256Hex } from "@server/security/totp";
import {
  COSE_ALG_ES256,
  COSE_ALG_RS256,
  encodeBase64Url,
  isPasskeyDomainAllowed,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from "@server/security/webauthn";

const CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MAX_PASSKEYS_PER_USER = 10;

const registerOptionsSchema = z.object({
  nickname: z.string().trim().min(1).max(80).optional(),
});

const registerVerifySchema = z.object({
  challengeId: z.string().uuid(),
  nickname: z.string().trim().min(1).max(80).default("Passkey"),
  attestationObject: z.string().min(16).max(16_384),
  clientDataJSON: z.string().min(16).max(4096),
  transports: z.array(z.string().max(32)).max(6).optional(),
});

const loginOptionsSchema = z.object({
  email: z.string().trim().email().max(254).optional(),
});

const assertionVerifySchema = z.object({
  challengeId: z.string().uuid(),
  credentialId: z.string().min(8).max(1024),
  authenticatorData: z.string().min(16).max(4096),
  clientDataJSON: z.string().min(16).max(4096),
  signature: z.string().min(16).max(2048),
});

async function checkPasskeyRateLimit(env: Env, key: string, softLimit = 20): Promise<boolean> {
  const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(key));
  const res = await stub.fetch("https://limiter/hit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ windowMs: 10 * 60_000, softLimit, maxDelayMs: 30_000 }),
  });
  const data = (await res.json()) as { allowed: boolean };
  return data.allowed;
}

async function loadCanonicalDomainForPasskeys(
  db: D1DatabaseSession | D1Database
): Promise<
  | { ok: true; canonicalDomain: string; firmName: string }
  | { ok: false; status: 400 | 403; error: string }
> {
  const firm = await db
    .prepare("SELECT canonical_domain, firm_name FROM firm_settings WHERE id = 'default'")
    .first<{ canonical_domain: string | null; firm_name: string | null }>();
  if (!firm?.canonical_domain || !isPasskeyDomainAllowed(firm.canonical_domain)) {
    return {
      ok: false,
      status: 403,
      error: "Passkeys require a custom canonical domain and are blocked on *.workers.dev",
    };
  }
  return {
    ok: true,
    canonicalDomain: firm.canonical_domain.trim().toLowerCase(),
    firmName: firm.firm_name ?? "CREInvestor",
  };
}

export function createPasskeyRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // List current user's registered passkeys
  router.get("/", enforceManifestPolicy("GET /api/auth/passkeys"), async (c) => {
    const principal = c.get("principal")!;
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT id, credential_id, algorithm, nickname, transports_json, last_used_at, created_at
         FROM passkeys WHERE user_id = ?1 ORDER BY created_at DESC`
      )
      .bind(principal.userId)
      .all<{
        id: string;
        credential_id: string;
        algorithm: number;
        nickname: string;
        transports_json: string | null;
        last_used_at: string | null;
        created_at: string;
      }>();

    const domainCheck = await loadCanonicalDomainForPasskeys(db);
    return c.json({
      passkeysEnabled: domainCheck.ok,
      rpId: domainCheck.ok ? domainCheck.canonicalDomain : null,
      passkeys: results.map((r) => ({
        id: r.id,
        credentialId: r.credential_id,
        algorithm: r.algorithm,
        nickname: r.nickname,
        lastUsedAt: r.last_used_at,
        createdAt: r.created_at,
      })),
    });
  });

  // Begin passkey registration (requires fresh step-up; strictly bound to canonicalDomain RP ID, blocked on *.workers.dev)
  router.post(
    "/register/options",
    enforceManifestPolicy("POST /api/auth/passkeys/register/options"),
    async (c) => {
      const principal = c.get("principal")!;
      registerOptionsSchema.safeParse(await c.req.json().catch(() => ({})));

      const db = primaryDb(c.env.DB);
      const domainCheck = await loadCanonicalDomainForPasskeys(db);
      if (!domainCheck.ok) {
        return c.json({ error: domainCheck.error, code: "PASSKEY_DOMAIN_BLOCKED" }, domainCheck.status);
      }

      const { results: existing } = await db
        .prepare("SELECT credential_id FROM passkeys WHERE user_id = ?1")
        .bind(principal.userId)
        .all<{ credential_id: string }>();

      if (existing.length >= MAX_PASSKEYS_PER_USER) {
        return c.json({ error: `Maximum of ${MAX_PASSKEYS_PER_USER} passkeys allowed per account` }, 400);
      }

      const challengeId = crypto.randomUUID();
      const challenge = encodeBase64Url(randomBytes(32));
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + CHALLENGE_TTL_MS).toISOString();

      await db
        .prepare(
          `INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, expires_at, created_at)
           VALUES (?1, ?2, 'register', ?3, ?4, ?5)`
        )
        .bind(challengeId, principal.userId, challenge, expiresIso, nowIso)
        .run();

      return c.json({
        challengeId,
        options: {
          challenge,
          rp: {
            id: domainCheck.canonicalDomain,
            name: domainCheck.firmName,
          },
          user: {
            id: encodeBase64Url(new TextEncoder().encode(principal.userId)),
            name: principal.email,
            displayName: principal.fullName,
          },
          pubKeyCredParams: [
            { type: "public-key", alg: COSE_ALG_ES256 },
            { type: "public-key", alg: COSE_ALG_RS256 },
          ],
          timeout: 120_000,
          attestation: "none",
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "required",
          },
          excludeCredentials: existing.map((e) => ({
            type: "public-key",
            id: e.credential_id,
          })),
        },
      });
    }
  );

  // Verify WebAuthn registration attestation and store passkey (atomically updating users.passkey_count)
  router.post(
    "/register/verify",
    enforceManifestPolicy("POST /api/auth/passkeys/register/verify"),
    async (c) => {
      const principal = c.get("principal")!;
      const parsed = registerVerifySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid passkey registration payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const domainCheck = await loadCanonicalDomainForPasskeys(db);
      if (!domainCheck.ok) {
        return c.json({ error: domainCheck.error, code: "PASSKEY_DOMAIN_BLOCKED" }, domainCheck.status);
      }

      const nowIso = new Date().toISOString();
      // Atomically consume single-use challenge bound to this user & purpose
      const chalRow = await db
        .prepare(
          `SELECT id, challenge FROM webauthn_challenges
           WHERE id = ?1 AND user_id = ?2 AND purpose = 'register'
             AND consumed_at IS NULL AND expires_at > ?3`
        )
        .bind(parsed.data.challengeId, principal.userId, nowIso)
        .first<{ id: string; challenge: string }>();

      if (!chalRow) {
        return c.json({ error: "Passkey registration challenge expired or invalid" }, 400);
      }

      const consumeRes = await db
        .prepare(
          "UPDATE webauthn_challenges SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL"
        )
        .bind(nowIso, chalRow.id)
        .run();
      if ((consumeRes.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Passkey challenge was already used" }, 409);
      }

      const verification = await verifyWebAuthnRegistration({
        attestationObjectB64Url: parsed.data.attestationObject,
        clientDataJSONB64Url: parsed.data.clientDataJSON,
        expectedChallenge: chalRow.challenge,
        canonicalDomain: domainCheck.canonicalDomain,
      });
      if (!verification.ok) {
        return c.json({ error: verification.reason }, 400);
      }

      const passkeyId = crypto.randomUUID();
      try {
        // Atomic conditional insert enforces MAX_PASSKEYS_PER_USER without a count-then-insert TOCTOU race.
        const batchRes = await db.batch([
          db
            .prepare(
              `INSERT INTO passkeys (
                 id, user_id, credential_id, public_key_spki_b64, algorithm,
                 sign_count, nickname, transports_json, created_at
               )
               SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
               WHERE (SELECT COUNT(*) FROM passkeys WHERE user_id = ?2) < ?10`
            )
            .bind(
              passkeyId,
              principal.userId,
              verification.credentialId,
              verification.publicKeySpkiB64,
              verification.algorithm,
              verification.signCount,
              parsed.data.nickname,
              parsed.data.transports ? JSON.stringify(parsed.data.transports) : null,
              nowIso,
              MAX_PASSKEYS_PER_USER
            ),
          db
            .prepare(
              `UPDATE users
               SET passkey_count = (SELECT COUNT(*) FROM passkeys WHERE user_id = ?1), updated_at = ?2
               WHERE id = ?1`
            )
            .bind(principal.userId, nowIso),
        ]);
        if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
          return c.json({ error: `Maximum of ${MAX_PASSKEYS_PER_USER} passkeys allowed per account` }, 400);
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "This passkey credential is already registered" }, 409);
        }
        throw err;
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.passkey_registered",
        targetType: "passkey",
        targetId: passkeyId,
        metadata: {
          nickname: parsed.data.nickname,
          algorithm: verification.algorithm,
          rpId: domainCheck.canonicalDomain,
        },
      });

      return c.json(
        {
          ok: true,
          passkey: {
            id: passkeyId,
            credentialId: verification.credentialId,
            nickname: parsed.data.nickname,
            algorithm: verification.algorithm,
            createdAt: nowIso,
          },
        },
        201
      );
    }
  );

  // Remove a registered passkey (requires fresh step-up)
  router.delete("/:id", enforceManifestPolicy("DELETE /api/auth/passkeys/:id"), async (c) => {
    const principal = c.get("principal")!;
    const passkeyId = c.req.param("id");
    const db = primaryDb(c.env.DB);

    const existing = await db
      .prepare("SELECT id, nickname FROM passkeys WHERE id = ?1 AND user_id = ?2")
      .bind(passkeyId, principal.userId)
      .first<{ id: string; nickname: string }>();
    if (!existing) {
      return c.json({ error: "Passkey not found" }, 404);
    }

    const nowIso = new Date().toISOString();
    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "auth.passkey_removed",
      targetType: "passkey",
      targetId: passkeyId,
      metadata: { nickname: existing.nickname },
    });

    await db.batch([
      db.prepare("DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2").bind(passkeyId, principal.userId),
      db
        .prepare(
          `UPDATE users
           SET passkey_count = (SELECT COUNT(*) FROM passkeys WHERE user_id = ?1), updated_at = ?2
           WHERE id = ?1`
        )
        .bind(principal.userId, nowIso),
    ]);

    return c.json({ ok: true });
  });

  // Public passkey login options (rate-limited; blocked on *.workers.dev)
  router.post(
    "/login/options",
    enforceManifestPolicy("POST /api/auth/passkeys/login/options"),
    async (c) => {
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      if (!(await checkPasskeyRateLimit(c.env, `pk_login_ip:${await sha256Hex(ip)}`, 30))) {
        return c.json({ error: "Too many passkey login attempts" }, 429);
      }

      // Never reveal account existence or credential IDs to unauthenticated callers (discoverable credentials — Low #9).
      loginOptionsSchema.safeParse(await c.req.json().catch(() => ({})));
      const db = primaryDb(c.env.DB);
      const domainCheck = await loadCanonicalDomainForPasskeys(db);
      if (!domainCheck.ok) {
        return c.json({ error: domainCheck.error, code: "PASSKEY_DOMAIN_BLOCKED" }, domainCheck.status);
      }

      const challengeId = crypto.randomUUID();
      const challenge = encodeBase64Url(randomBytes(32));
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + CHALLENGE_TTL_MS).toISOString();

      await db
        .prepare(
          `INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, expires_at, created_at)
           VALUES (?1, NULL, 'login', ?2, ?3, ?4)`
        )
        .bind(challengeId, challenge, expiresIso, nowIso)
        .run();

      return c.json({
        challengeId,
        options: {
          challenge,
          rpId: domainCheck.canonicalDomain,
          timeout: 120_000,
          userVerification: "required",
        },
      });
    }
  );

  // Verify public passkey login assertion -> creates MFA-verified + passkey step-up session!
  router.post(
    "/login/verify",
    enforceManifestPolicy("POST /api/auth/passkeys/login/verify"),
    async (c) => {
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      if (!(await checkPasskeyRateLimit(c.env, `pk_login_ip:${await sha256Hex(ip)}`, 30))) {
        return c.json({ error: "Too many passkey login attempts" }, 429);
      }

      const parsed = assertionVerifySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid passkey login payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const domainCheck = await loadCanonicalDomainForPasskeys(db);
      if (!domainCheck.ok) {
        return c.json({ error: domainCheck.error, code: "PASSKEY_DOMAIN_BLOCKED" }, domainCheck.status);
      }

      const nowIso = new Date().toISOString();
      const chalRow = await db
        .prepare(
          `SELECT id, user_id, challenge FROM webauthn_challenges
           WHERE id = ?1 AND purpose = 'login' AND consumed_at IS NULL AND expires_at > ?2`
        )
        .bind(parsed.data.challengeId, nowIso)
        .first<{ id: string; user_id: string | null; challenge: string }>();
      if (!chalRow) {
        return c.json({ error: "Passkey login challenge expired or invalid" }, 401);
      }

      const consumeRes = await db
        .prepare(
          "UPDATE webauthn_challenges SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL"
        )
        .bind(nowIso, chalRow.id)
        .run();
      if ((consumeRes.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Passkey challenge was already used" }, 401);
      }

      const pk = await db
        .prepare(
          `SELECT p.id, p.user_id, p.public_key_spki_b64, p.algorithm, p.sign_count,
                  u.email, u.full_name, u.role, u.is_active
           FROM passkeys p
           INNER JOIN users u ON u.id = p.user_id
           WHERE p.credential_id = ?1`
        )
        .bind(parsed.data.credentialId)
        .first<{
          id: string;
          user_id: string;
          public_key_spki_b64: string;
          algorithm: number;
          sign_count: number;
          email: string;
          full_name: string;
          role: string;
          is_active: number;
        }>();

      if (!pk || pk.is_active !== 1 || (chalRow.user_id && chalRow.user_id !== pk.user_id)) {
        return c.json({ error: "Passkey verification failed" }, 401);
      }

      const verifyRes = await verifyWebAuthnAssertion({
        authenticatorDataB64Url: parsed.data.authenticatorData,
        clientDataJSONB64Url: parsed.data.clientDataJSON,
        signatureB64Url: parsed.data.signature,
        storedPublicKeySpkiB64: pk.public_key_spki_b64,
        storedAlgorithm: pk.algorithm,
        storedSignCount: pk.sign_count,
        expectedChallenge: chalRow.challenge,
        canonicalDomain: domainCheck.canonicalDomain,
      });
      if (!verifyRes.ok) {
        return c.json({ error: verifyRes.reason }, 401);
      }

      // Atomic sign_count update prevents concurrent replay/clone race before issuing session (Low #8).
      const scRes = await db
        .prepare(
          `UPDATE passkeys
           SET sign_count = ?1, last_used_at = ?2
           WHERE id = ?3 AND (sign_count < ?1 OR (sign_count = 0 AND ?1 = 0))`
        )
        .bind(verifyRes.newSignCount, nowIso, pk.id)
        .run();
      if ((scRes.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Passkey signature counter conflict (possible cloned authenticator)" }, 401);
      }

      const keyState = await resolveKeyRingState(c.env);
      const ring = keyState.status !== "uninitialized" && keyState.status !== "key_mismatch" ? keyState.ring : null;

      const session = await createSession({
        env: c.env,
        userId: pk.user_id,
        request: c.req.raw,
        ring,
        mfaVerified: true,
        stepUpMethod: "passkey",
      });

      await appendAuditLog(c.env, {
        actorId: pk.user_id,
        actorRole: pk.role,
        action: "auth.login_passkey",
        targetType: "passkey",
        targetId: pk.id,
        metadata: { rpId: domainCheck.canonicalDomain },
      });

      c.header("Set-Cookie", session.setCookie);
      return c.json({
        ok: true,
        mfaRequired: false,
        user: {
          id: pk.user_id,
          email: pk.email,
          fullName: pk.full_name,
          role: pk.role,
        },
      });
    }
  );

  // Begin passkey step-up (also supports completing pending MFA for passkey-enrolled users!)
  router.post(
    "/step-up/options",
    enforceManifestPolicy("POST /api/auth/passkeys/step-up/options"),
    async (c) => {
      const principal = c.get("principal")!;
      const db = primaryDb(c.env.DB);
      const domainCheck = await loadCanonicalDomainForPasskeys(db);
      if (!domainCheck.ok) {
        return c.json({ error: domainCheck.error, code: "PASSKEY_DOMAIN_BLOCKED" }, domainCheck.status);
      }

      const { results: creds } = await db
        .prepare("SELECT credential_id FROM passkeys WHERE user_id = ?1")
        .bind(principal.userId)
        .all<{ credential_id: string }>();

      if (creds.length === 0) {
        return c.json({ error: "No passkeys registered on this account" }, 400);
      }

      const challengeId = crypto.randomUUID();
      const challenge = encodeBase64Url(randomBytes(32));
      const nowIso = new Date().toISOString();
      const expiresIso = new Date(Date.now() + CHALLENGE_TTL_MS).toISOString();

      await db
        .prepare(
          `INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, expires_at, created_at)
           VALUES (?1, ?2, 'step_up', ?3, ?4, ?5)`
        )
        .bind(challengeId, principal.userId, challenge, expiresIso, nowIso)
        .run();

      return c.json({
        challengeId,
        options: {
          challenge,
          rpId: domainCheck.canonicalDomain,
          timeout: 120_000,
          userVerification: "required",
          allowCredentials: creds.map((r) => ({ type: "public-key", id: r.credential_id })),
        },
      });
    }
  );

  // Verify passkey step-up assertion -> rotates session with mfaVerified=true & stepUpMethod='passkey'
  router.post(
    "/step-up/verify",
    enforceManifestPolicy("POST /api/auth/passkeys/step-up/verify"),
    async (c) => {
      const principal = c.get("principal")!;
      const parsed = assertionVerifySchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid passkey verification payload" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const domainCheck = await loadCanonicalDomainForPasskeys(db);
      if (!domainCheck.ok) {
        return c.json({ error: domainCheck.error, code: "PASSKEY_DOMAIN_BLOCKED" }, domainCheck.status);
      }

      const nowIso = new Date().toISOString();
      const chalRow = await db
        .prepare(
          `SELECT id, challenge FROM webauthn_challenges
           WHERE id = ?1 AND user_id = ?2 AND purpose = 'step_up'
             AND consumed_at IS NULL AND expires_at > ?3`
        )
        .bind(parsed.data.challengeId, principal.userId, nowIso)
        .first<{ id: string; challenge: string }>();
      if (!chalRow) {
        return c.json({ error: "Passkey step-up challenge expired or invalid" }, 400);
      }

      const consumeRes = await db
        .prepare(
          "UPDATE webauthn_challenges SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL"
        )
        .bind(nowIso, chalRow.id)
        .run();
      if ((consumeRes.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Passkey challenge was already used" }, 409);
      }

      const pk = await db
        .prepare(
          `SELECT id, public_key_spki_b64, algorithm, sign_count
           FROM passkeys WHERE credential_id = ?1 AND user_id = ?2`
        )
        .bind(parsed.data.credentialId, principal.userId)
        .first<{
          id: string;
          public_key_spki_b64: string;
          algorithm: number;
          sign_count: number;
        }>();
      if (!pk) {
        return c.json({ error: "Passkey does not belong to this account" }, 403);
      }

      const verifyRes = await verifyWebAuthnAssertion({
        authenticatorDataB64Url: parsed.data.authenticatorData,
        clientDataJSONB64Url: parsed.data.clientDataJSON,
        signatureB64Url: parsed.data.signature,
        storedPublicKeySpkiB64: pk.public_key_spki_b64,
        storedAlgorithm: pk.algorithm,
        storedSignCount: pk.sign_count,
        expectedChallenge: chalRow.challenge,
        canonicalDomain: domainCheck.canonicalDomain,
      });
      if (!verifyRes.ok) {
        return c.json({ error: verifyRes.reason }, 401);
      }

      // Atomic sign_count update prevents concurrent replay/clone race before issuing session (Low #8).
      const scRes = await db
        .prepare(
          `UPDATE passkeys
           SET sign_count = ?1, last_used_at = ?2
           WHERE id = ?3 AND (sign_count < ?1 OR (sign_count = 0 AND ?1 = 0))`
        )
        .bind(verifyRes.newSignCount, nowIso, pk.id)
        .run();
      if ((scRes.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Passkey signature counter conflict (possible cloned authenticator)" }, 401);
      }

      const keyState = await resolveKeyRingState(c.env);
      const ring = keyState.status !== "uninitialized" && keyState.status !== "key_mismatch" ? keyState.ring : null;

      const rotated = await rotateSession({
        env: c.env,
        oldSessionId: principal.sessionId,
        userId: principal.userId,
        request: c.req.raw,
        ring,
        mfaVerified: true,
        stepUpMethod: "passkey",
        preserveAbsoluteExpiresAt: principal.mfaVerifiedAt ? principal.absoluteExpiresAt : null,
      });

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "auth.step_up_verified",
        targetType: "passkey",
        targetId: pk.id,
        metadata: { method: "passkey" },
      });

      c.header("Set-Cookie", rotated.setCookie);
      return c.json({ ok: true, method: "passkey" });
    }
  );

  return router;
}
