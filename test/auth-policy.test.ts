import { applyD1Migrations, env, runInDurableObject, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import {
  computeKeyFingerprint,
  encodeBase64,
  parseFieldKeyVersion,
  verifyAuditChain,
  type SignedAuditChainEntry,
} from "@server/crypto";
import { app } from "@server/index";
import { appendAuditLog, triggerAuditAnchor } from "@server/security/audit-client";
import { normalizeCanonicalDomain } from "@server/security/host-csrf";
import { invalidateKeyRingCache, resolveKeyRingState } from "@server/security/keyring-runtime";
import {
  ARGON2ID_PARAMS,
  hashPassword,
  needsPasswordRehash,
  verifyDummyPassword,
  verifyPassword,
} from "@server/security/password";
import { ROUTE_POLICIES } from "@server/security/policy";
import { generateTotpCodeForStep, sha256Hex } from "@server/security/totp";
import { verifyTurnstileToken } from "@server/security/turnstile";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 11 + 3) & 0xff))
);
const MASTER_KEY_V2 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (0xee - i * 7) & 0xff))
);
const MASTER_KEY_WRONG = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 5 + 0x90) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 13 + 0x41) & 0xff))
);
const CANONICAL_HOST = "creinvestor.app";
const ORIGIN = `https://${CANONICAL_HOST}`;

function extractCookie(res: Response): string {
  const setCookie = res.headers.get("Set-Cookie");
  if (!setCookie) throw new Error(`Missing Set-Cookie header (status=${res.status})`);
  return setCookie.split(";")[0]!;
}

async function apiReq(
  method: string,
  url: string,
  body: Record<string, unknown> | null,
  options?: { cookie?: string; origin?: string; envOverride?: Partial<typeof env> }
): Promise<Response> {
  const targetOrigin = options?.origin ?? new URL(url).origin;
  const headers: Record<string, string> = {
    Origin: targetOrigin,
    "Sec-Fetch-Site": "same-origin",
  };
  if (body !== null) {
    headers["Content-Type"] = "application/json";
  }
  if (options?.cookie) {
    headers.Cookie = options.cookie;
  }
  const req = new Request(url, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  if (options?.envOverride) {
    return app.fetch(req, { ...env, ...options.envOverride });
  }
  return SELF.fetch(req);
}

async function setAuditSequencerSecrets(secrets: {
  ENCRYPTION_MASTER_KEY?: string;
  ENCRYPTION_MASTER_KEY_PREVIOUS?: string;
}): Promise<void> {
  const stub = env.AUDIT_SEQUENCER.get(env.AUDIT_SEQUENCER.idFromName("singleton"));
  await runInDurableObject(stub, (instance) => {
    const target = instance as unknown as { env: Record<string, unknown> };
    target.env.ENCRYPTION_MASTER_KEY = secrets.ENCRYPTION_MASTER_KEY;
    target.env.ENCRYPTION_MASTER_KEY_PREVIOUS = secrets.ENCRYPTION_MASTER_KEY_PREVIOUS;
  });
}

describe("Commit 3: Auth, Policy Core, Setup Wizard, Direct Email OTP & Audit Sequencer", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("route-manifest coverage: every registered /api/* route has an explicit policy in ROUTE_POLICIES", () => {
    const registeredApiRoutes = new Set<string>();
    for (const route of app.routes) {
      if (!route.path.startsWith("/api/")) continue;
      if (route.path === "/api/*" || route.method === "ALL") continue;
      const key = `${route.method.toUpperCase()} ${route.path}`;
      registeredApiRoutes.add(key);
      expect(ROUTE_POLICIES[key], `Missing ROUTE_POLICIES declaration for ${key}`).toBeDefined();
    }

    for (const declared of Object.keys(ROUTE_POLICIES)) {
      expect(
        registeredApiRoutes.has(declared),
        `Stale ROUTE_POLICIES declaration: ${declared}`
      ).toBe(true);
    }
    expect(registeredApiRoutes.size).toBeGreaterThanOrEqual(19);
  });

  it("rejects *.workers.dev and localhost as canonical domain in prod, while accepting punycode TLDs (L1)", () => {
    expect(normalizeCanonicalDomain("creinvestor.sub.workers.dev")).toBeNull();
    expect(normalizeCanonicalDomain("localhost")).toBeNull();
    expect(normalizeCanonicalDomain("127.0.0.1")).toBeNull();
    expect(normalizeCanonicalDomain("localhost", { allowLocalhost: true })).toBe("localhost");
    expect(normalizeCanonicalDomain("creinvestor.app")).toBe("creinvestor.app");
    expect(normalizeCanonicalDomain("portal.xn--p1ai")).toBe("portal.xn--p1ai");
  });

  it("hashes and verifies passwords with static-bundled Argon2id WASM at OWASP m=19456, t=2, p=1", async () => {
    const hash = await hashPassword("Sponsor-Security-Passphrase-2026!");
    expect(hash).toMatch(
      new RegExp(
        `^\\$argon2id\\$v=19\\$m=${ARGON2ID_PARAMS.memorySize},t=${ARGON2ID_PARAMS.iterations},p=${ARGON2ID_PARAMS.parallelism}\\$`
      )
    );
    expect(needsPasswordRehash(hash)).toBe(false);
    expect(await verifyPassword("Sponsor-Security-Passphrase-2026!", hash)).toBe(true);
    expect(await verifyPassword("wrong-password-123456", hash)).toBe(false);
    await verifyDummyPassword("anything");
  });

  it("enforces Turnstile fail-closed, rejects 1x/2x/3x outside localhost, and checks hostname/action (P-H2, L4)", async () => {
    const prodReq = new Request(`${ORIGIN}/api/auth/login`, { method: "POST" });
    const localReq = new Request("http://localhost:5173/api/auth/login", { method: "POST" });

    expect(
      (
        await verifyTurnstileToken({
          request: prodReq,
          env: { ...env, DEV_ALLOW_LOCALHOST: "true" },
          config: { siteKey: null, secretKey: null, source: "none" },
          token: "tok",
        })
      ).ok
    ).toBe(false);

    expect(
      (
        await verifyTurnstileToken({
          request: prodReq,
          env: { ...env, DEV_ALLOW_LOCALHOST: "true" },
          config: {
            siteKey: "1x00000000000000000000AA",
            secretKey: "1x0000000000000000000000000000000AA",
            source: "env",
          },
          token: "tok",
        })
      ).ok
    ).toBe(false);

    expect(
      (
        await verifyTurnstileToken({
          request: localReq,
          env: { ...env, DEV_ALLOW_LOCALHOST: "true" },
          config: {
            siteKey: "1x00000000000000000000AA",
            secretKey: "1x0000000000000000000000000000000AA",
            source: "env",
          },
          token: "tok",
        })
      ).ok
    ).toBe(true);

    // Hostname mismatch rejected (L4)
    const wrongHostFetch = vi.fn(async () =>
      Response.json({ success: true, hostname: "evil.example", action: "login" })
    ) as unknown as typeof fetch;
    expect(
      (
        await verifyTurnstileToken({
          request: prodReq,
          env,
          config: {
            siteKey: "0x4AAAAAAA_prod_site",
            secretKey: "0x4AAAAAAA_prod_secret",
            source: "env",
          },
          token: "tok",
          expectedHostname: CANONICAL_HOST,
          expectedAction: "login",
          fetcher: wrongHostFetch,
        })
      ).ok
    ).toBe(false);

    // Missing action or mismatched action rejected when expectedAction is set
    const missingActionFetch = vi.fn(async () =>
      Response.json({ success: true, hostname: CANONICAL_HOST })
    ) as unknown as typeof fetch;
    expect(
      (
        await verifyTurnstileToken({
          request: prodReq,
          env,
          config: {
            siteKey: "0x4AAAAAAA_prod_site",
            secretKey: "0x4AAAAAAA_prod_secret",
            source: "env",
          },
          token: "tok",
          expectedHostname: CANONICAL_HOST,
          expectedAction: "login",
          fetcher: missingActionFetch,
        })
      ).ok
    ).toBe(false);

    const missingHostFetch = vi.fn(async () =>
      Response.json({ success: true, action: "login" })
    ) as unknown as typeof fetch;
    expect(
      (
        await verifyTurnstileToken({
          request: prodReq,
          env,
          config: {
            siteKey: "0x4AAAAAAA_prod_site",
            secretKey: "0x4AAAAAAA_prod_secret",
            source: "env",
          },
          token: "tok",
          expectedHostname: CANONICAL_HOST,
          expectedAction: "login",
          fetcher: missingHostFetch,
        })
      ).ok
    ).toBe(false);
  });

  it("end-to-end: Setup Wizard, Host/503/CSRF, runtime RBAC matrix, TOTP lockout (H1), strongest-factor step-up, password reset, concurrent AuditSequencer, Turnstile probe (M4), and atomic v1->v2 rotation + finalize (H2, M5)", async () => {
    const prodEnv: Partial<typeof env> = {
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      SETUP_TOKEN,
      TURNSTILE_SITE_KEY: "0x4AAAAAAA_prod_site",
      TURNSTILE_SECRET_KEY: "0x4AAAAAAA_prod_secret",
    };
    await setAuditSequencerSecrets({
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
    });
    invalidateKeyRingCache();

    // 1. Setup centrally rejects missing/weak SETUP_TOKEN
    expect(
      (
        await apiReq(
          "POST",
          "https://creinvestor.sub.workers.dev/api/setup/domain",
          { setupToken: SETUP_TOKEN, canonicalDomain: CANONICAL_HOST, firmName: "Firm" },
          { envOverride: { ENCRYPTION_MASTER_KEY: MASTER_KEY_V1, SETUP_TOKEN: undefined } }
        )
      ).status
    ).toBe(503);

    // *.workers.dev rejected as canonicalDomain (L1)
    expect(
      (
        await apiReq(
          "POST",
          "https://creinvestor.sub.workers.dev/api/setup/domain",
          {
            setupToken: SETUP_TOKEN,
            canonicalDomain: "creinvestor.sub.workers.dev",
            firmName: "Firm",
          },
          { envOverride: prodEnv }
        )
      ).status
    ).toBe(400);

    // Step 1 on workers.dev succeeds
    expect(
      (
        await apiReq(
          "POST",
          "https://creinvestor.sub.workers.dev/api/setup/domain",
          {
            setupToken: SETUP_TOKEN,
            canonicalDomain: CANONICAL_HOST,
            firmName: "Monroe Residential Partners",
            senderEmail: "updates@updates.creinvestor.app",
          },
          { envOverride: prodEnv }
        )
      ).status
    ).toBe(200);

    // Step 2 rejected on workers.dev (421), wrong key rejected (400), right key pinned (200)
    expect(
      (
        await apiReq(
          "POST",
          "https://creinvestor.sub.workers.dev/api/setup/verify-recovery-kit",
          { setupToken: SETUP_TOKEN, masterKeyConfirmation: MASTER_KEY_V1 },
          { envOverride: prodEnv }
        )
      ).status
    ).toBe(421);

    expect(
      (
        await apiReq(
          "POST",
          `${ORIGIN}/api/setup/verify-recovery-kit`,
          { setupToken: SETUP_TOKEN, masterKeyConfirmation: MASTER_KEY_V1 },
          { envOverride: prodEnv }
        )
      ).status
    ).toBe(200);

    // Step 2.5 init-totp pinned to adminEmail & confirmed fingerprint (M2)
    const initTotpRes = await apiReq(
      "POST",
      `${ORIGIN}/api/setup/init-totp`,
      { setupToken: SETUP_TOKEN, adminEmail: "admin@creinvestor.app" },
      { envOverride: prodEnv }
    );
    expect(initTotpRes.status).toBe(200);
    const { secretBase32 } = (await initTotpRes.json()) as { secretBase32: string };

    const currentStep = Math.floor(Date.now() / 1000 / 30);
    const totp0 = await generateTotpCodeForStep(secretBase32, currentStep);

    // Step 3 rejects missing Turnstile in prod (H3), rejects mismatched adminEmail (Nit), rejects swapped master key (M2)
    expect(
      (
        await apiReq(
          "POST",
          `${ORIGIN}/api/setup/complete`,
          {
            setupToken: SETUP_TOKEN,
            adminEmail: "admin@creinvestor.app",
            adminFullName: "Sponsor Admin",
            adminPassword: "Very-Strong-Sponsor-Password-2026!",
            totpCode: totp0,
          },
          { envOverride: prodEnv }
        )
      ).status
    ).toBe(403);

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const params = new URLSearchParams(typeof init?.body === "string" ? init.body : "");
      const secret = params.get("secret") ?? "";
      const token = params.get("response") ?? "";
      if (secret === "bad_probe_secret") {
        return Response.json({ success: false, "error-codes": ["invalid-input-secret"] });
      }
      let action = "login";
      if (token.startsWith("ts-setup")) action = "setup";
      else if (token.startsWith("ts-settings")) action = "settings_verify";
      else if (token.startsWith("ts-reset")) action = "password_reset";
      else if (token === "ts-wrong-action") action = "login";
      return Response.json({ success: true, hostname: CANONICAL_HOST, action });
    });

    try {
      // Mismatched adminEmail from init-totp rejected (400)
      expect(
        (
          await apiReq(
            "POST",
            `${ORIGIN}/api/setup/complete`,
            {
              setupToken: SETUP_TOKEN,
              adminEmail: "other@creinvestor.app",
              adminFullName: "Sponsor Admin",
              adminPassword: "Very-Strong-Sponsor-Password-2026!",
              totpCode: totp0,
              turnstileToken: "ts-setup-tok",
            },
            { envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      // Changed ENCRYPTION_MASTER_KEY after Recovery Kit confirmation rejected (M2: 409)
      expect(
        (
          await apiReq(
            "POST",
            `${ORIGIN}/api/setup/complete`,
            {
              setupToken: SETUP_TOKEN,
              adminEmail: "admin@creinvestor.app",
              adminFullName: "Sponsor Admin",
              adminPassword: "Very-Strong-Sponsor-Password-2026!",
              totpCode: totp0,
              turnstileToken: "ts-setup-tok",
            },
            { envOverride: { ...prodEnv, ENCRYPTION_MASTER_KEY: MASTER_KEY_V2 } }
          )
        ).status
      ).toBe(409);

      // Valid atomic setup complete
      const completeRes = await apiReq(
        "POST",
        `${ORIGIN}/api/setup/complete`,
        {
          setupToken: SETUP_TOKEN,
          adminEmail: "admin@creinvestor.app",
          adminFullName: "Sponsor Admin",
          adminPassword: "Very-Strong-Sponsor-Password-2026!",
          totpCode: totp0,
          turnstileToken: "ts-setup-tok",
        },
        { envOverride: prodEnv }
      );
      expect(completeRes.status).toBe(201);
      const completeBody = (await completeRes.json()) as {
        recoveryCodes: string[];
        user: { id: string };
      };
      expect(completeBody.recoveryCodes).toHaveLength(10);
      let adminCookie = extractCookie(completeRes);

      // 2. Live Runtime Policy Matrix Test (M7):
      // Every session-protected route returns exact 401 when unauthenticated, and setup_token routes return 401/409!
      for (const [routeKey, policy] of Object.entries(ROUTE_POLICIES)) {
        if (policy === "public") continue;
        const [method, path] = routeKey.split(" ") as [string, string];
        const res = await apiReq(method, `${ORIGIN}${path}`, method === "GET" ? null : {}, {
          envOverride: prodEnv,
        });
        if (policy === "setup_token") {
          expect(
            [401, 409].includes(res.status),
            `Unauthenticated setup_token route ${routeKey} must return 401 or 409, got ${res.status}`
          ).toBe(true);
        } else {
          expect(
            res.status,
            `Unauthenticated ${routeKey} (${policy}) must return 401, got ${res.status}`
          ).toBe(401);
        }
      }

      // Malformed percent-encoded cookie does NOT 500 (Nit)
      const malformedCookieRes = await app.fetch(
        new Request(`${ORIGIN}/api/auth/me`, {
          headers: { Cookie: "__Host-cre_session=%E0%A4%A" },
        }),
        { ...env, ...prodEnv }
      );
      expect(malformedCookieRes.status).toBe(401);

      // 3. Post-setup canonical host & pre-login 503 guard
      expect(
        (
          await app.fetch(new Request("https://creinvestor.sub.workers.dev/app"), {
            ...env,
            ...prodEnv,
          })
        ).status
      ).toBe(308);

      const mismatchPage = await app.fetch(new Request(`${ORIGIN}/`), {
        ...env,
        ...prodEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_WRONG,
      });
      expect(mismatchPage.status).toBe(503);

      // 4. Turnstile settings anti-lockout (M4): single key rejected, test key rejected, missing/wrong-action/bad-secret verification rejected, live settings_verify token accepted
      expect(
        (
          await apiReq(
            "PATCH",
            `${ORIGIN}/api/admin/security/settings`,
            { turnstileSiteKey: "0x4AAAAAAA_only_site" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      expect(
        (
          await apiReq(
            "PATCH",
            `${ORIGIN}/api/admin/security/settings`,
            {
              turnstileSiteKey: "1x00000000000000000000AA",
              turnstileSecretKey: "1x0000000000000000000000000000000AA",
              turnstileVerificationToken: "ts-settings-tok",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      // Missing turnstileVerificationToken rejected (M4)
      expect(
        (
          await apiReq(
            "PATCH",
            `${ORIGIN}/api/admin/security/settings`,
            {
              turnstileSiteKey: "0x4AAAAAAA_site",
              turnstileSecretKey: "0x4AAAAAAA_secret",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      // Wrong-action verification token rejected (M4)
      expect(
        (
          await apiReq(
            "PATCH",
            `${ORIGIN}/api/admin/security/settings`,
            {
              turnstileSiteKey: "0x4AAAAAAA_site",
              turnstileSecretKey: "0x4AAAAAAA_secret",
              turnstileVerificationToken: "ts-wrong-action",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      expect(
        (
          await apiReq(
            "PATCH",
            `${ORIGIN}/api/admin/security/settings`,
            {
              turnstileSiteKey: "0x4AAAAAAA_site",
              turnstileSecretKey: "bad_probe_secret",
              turnstileVerificationToken: "ts-settings-tok",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      expect(
        (
          await apiReq(
            "PATCH",
            `${ORIGIN}/api/admin/security/settings`,
            {
              securityContactEmail: "security@creinvestor.app",
              turnstileSiteKey: "0x4AAAAAAA_override_site",
              turnstileSecretKey: "0x4AAAAAAA_override_secret",
              turnstileVerificationToken: "ts-settings-tok",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(200);

      // security.txt serves 200 when active, returns 404 once expired (L8)
      expect(
        (await app.fetch(new Request(`${ORIGIN}/.well-known/security.txt`), { ...env, ...prodEnv }))
          .status
      ).toBe(200);
      await env.DB.prepare(
        "UPDATE firm_settings SET security_txt_expires_at = '2020-01-01T00:00:00.000Z' WHERE id = 'default'"
      ).run();
      expect(
        (await app.fetch(new Request(`${ORIGIN}/.well-known/security.txt`), { ...env, ...prodEnv }))
          .status
      ).toBe(404);

      // 5. H1: TOTP 10-failure lockout + pending-MFA 5-attempt session revocation + recovery code unlock!
      const sentEmails: Array<{ to: unknown; subject?: string; text?: string }> = [];
      const envWithEmail: Partial<typeof env> = {
        ...prodEnv,
        EMAIL: {
          send: async (msg: { to: unknown; subject?: string; text?: string }) => {
            sentEmails.push(msg);
            return { messageId: "msg_1" };
          },
        } as unknown as typeof env.EMAIL,
      };

      // Simulate 2 pending-MFA sessions x 5 wrong TOTP guesses = 10 consecutive failures -> TOTP LOCKED (423)!
      for (let sessionRound = 0; sessionRound < 2; sessionRound++) {
        // Reset rate limiter so we specifically exercise the DB 5-per-session & 10-consecutive-TOTP lockout!
        const mfaLimiter = env.SECURITY_LIMITER.get(
          env.SECURITY_LIMITER.idFromName(`mfa:${completeBody.user.id}`)
        );
        await mfaLimiter.fetch("https://limiter/reset", { method: "POST" });

        const loginR = await apiReq(
          "POST",
          `${ORIGIN}/api/auth/login`,
          {
            email: "admin@creinvestor.app",
            password: "Very-Strong-Sponsor-Password-2026!",
            turnstileToken: "ts-tok",
          },
          { envOverride: envWithEmail }
        );
        expect(loginR.status).toBe(200);
        const pendingCookie = extractCookie(loginR);

        // Live pending-MFA matrix check (M7): pending-MFA session refused (403) on EVERY MFA-gated route!
        if (sessionRound === 0) {
          for (const [routeKey, policy] of Object.entries(ROUTE_POLICIES)) {
            if (
              policy === "public" ||
              policy === "setup_token" ||
              policy === "authenticated_allow_pending_mfa"
            ) {
              continue;
            }
            const [method, path] = routeKey.split(" ") as [string, string];
            const res = await apiReq(method, `${ORIGIN}${path}`, method === "GET" ? null : {}, {
              cookie: pendingCookie,
              envOverride: envWithEmail,
            });
            expect(
              res.status,
              `Pending-MFA session on ${routeKey} (${policy}) must return 403, got ${res.status}`
            ).toBe(403);
          }
        }

        for (let attempt = 1; attempt <= 5; attempt++) {
          await mfaLimiter.fetch("https://limiter/reset", { method: "POST" });
          const badMfa = await apiReq(
            "POST",
            `${ORIGIN}/api/auth/mfa/verify`,
            { method: "totp", code: "000000" },
            { cookie: pendingCookie, envOverride: envWithEmail }
          );
          if (sessionRound === 1 && attempt === 5) {
            expect(badMfa.status).toBe(423); // 10th consecutive failure locks TOTP!
          } else {
            expect(badMfa.status).toBe(401);
          }
        }
        // 6th call on revoked pending session MUST return 401
        const revokedPending = await apiReq(
          "POST",
          `${ORIGIN}/api/auth/mfa/verify`,
          { method: "totp", code: "000000" },
          { cookie: pendingCookie, envOverride: envWithEmail }
        );
        expect(revokedPending.status).toBe(401);
      }

      // Security alert email was dispatched on TOTP lockout!
      expect(sentEmails.some((e) => (e.subject ?? "").includes("TOTP MFA locked"))).toBe(true);

      // Recovery code unlocks TOTP lockout and rotates session
      const loginUnlock = await apiReq(
        "POST",
        `${ORIGIN}/api/auth/login`,
        {
          email: "admin@creinvestor.app",
          password: "Very-Strong-Sponsor-Password-2026!",
          turnstileToken: "ts-tok",
        },
        { envOverride: envWithEmail }
      );
      const pendingUnlock = extractCookie(loginUnlock);
      const unlockRes = await apiReq(
        "POST",
        `${ORIGIN}/api/auth/mfa/verify`,
        { method: "recovery_code", code: completeBody.recoveryCodes[0]! },
        { cookie: pendingUnlock, envOverride: envWithEmail }
      );
      expect(unlockRes.status).toBe(200);
      adminCookie = extractCookie(unlockRes);

      // Already-MFA-verified session cannot use /mfa/verify as a second TOTP guessing endpoint (H1)
      expect(
        (
          await apiReq(
            "POST",
            `${ORIGIN}/api/auth/mfa/verify`,
            { method: "totp", code: "123456" },
            { cookie: adminCookie, envOverride: envWithEmail }
          )
        ).status
      ).toBe(400);

      // Step-up via TOTP succeeds and preserves original absolute_expires_at (L2)
      const beforeSess = await env.DB.prepare(
        "SELECT absolute_expires_at FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1"
      )
        .bind(completeBody.user.id)
        .first<{ absolute_expires_at: string }>();

      const totpNext = await generateTotpCodeForStep(secretBase32, currentStep + 1);
      const stepUpRes = await apiReq(
        "POST",
        `${ORIGIN}/api/auth/step-up/verify`,
        { method: "totp", code: totpNext },
        { cookie: adminCookie, envOverride: envWithEmail }
      );
      expect(stepUpRes.status).toBe(200);
      adminCookie = extractCookie(stepUpRes);

      const afterSess = await env.DB.prepare(
        "SELECT absolute_expires_at FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1"
      )
        .bind(completeBody.user.id)
        .first<{ absolute_expires_at: string }>();
      expect(afterSess!.absolute_expires_at).toBe(beforeSess!.absolute_expires_at);

      // L-c: Step-up gated recovery code regeneration revokes old unused codes and issues 10 fresh ones
      const regenRes = await apiReq(
        "POST",
        `${ORIGIN}/api/auth/recovery-codes/regenerate`,
        {},
        { cookie: adminCookie, envOverride: envWithEmail }
      );
      expect(regenRes.status).toBe(200);
      const regenBody = (await regenRes.json()) as { recoveryCodes: string[] };
      expect(regenBody.recoveryCodes).toHaveLength(10);
      const activeCodesRow = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM recovery_codes WHERE user_id = ?1 AND used_at IS NULL"
      )
        .bind(completeBody.user.id)
        .first<{ cnt: number }>();
      expect(activeCodesRow?.cnt).toBe(10);

      // L-d: Email-OTP 10-consecutive-failure lockout for an investor without stronger MFA factors
      const lpUserId = crypto.randomUUID();
      const lpPasswordHash = await hashPassword("LP-Strong-Passphrase-2026!");
      const lpNow = new Date().toISOString();
      await env.DB.prepare(
        `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, passkey_count, is_active, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'investor', ?4, 0, 0, 1, ?5, ?5)`
      )
        .bind(lpUserId, "lp@example.com", "LP Investor", lpPasswordHash, lpNow)
        .run();

      const lpLoginRes = await apiReq(
        "POST",
        `${ORIGIN}/api/auth/login`,
        {
          email: "lp@example.com",
          password: "LP-Strong-Passphrase-2026!",
          turnstileToken: "ts-login-tok",
        },
        { envOverride: envWithEmail }
      );
      expect(lpLoginRes.status).toBe(200);
      const lpCookie = extractCookie(lpLoginRes);
      const lpStepUpLimiter = env.SECURITY_LIMITER.get(
        env.SECURITY_LIMITER.idFromName(`stepup:${lpUserId}`)
      );
      const lpOtpReqLimiter = env.SECURITY_LIMITER.get(
        env.SECURITY_LIMITER.idFromName(`otp_req:${lpUserId}`)
      );

      for (let round = 0; round < 2; round++) {
        await lpOtpReqLimiter.fetch("https://limiter/reset", { method: "POST" });
        expect(
          (
            await apiReq("POST", `${ORIGIN}/api/auth/step-up/request-email-otp`, {}, {
              cookie: lpCookie,
              envOverride: envWithEmail,
            })
          ).status
        ).toBe(200);

        for (let attempt = 1; attempt <= 5; attempt++) {
          await lpStepUpLimiter.fetch("https://limiter/reset", { method: "POST" });
          const badOtpRes = await apiReq(
            "POST",
            `${ORIGIN}/api/auth/step-up/verify`,
            { method: "email_otp", code: "000000" },
            { cookie: lpCookie, envOverride: envWithEmail }
          );
          if (round === 1 && attempt === 5) {
            expect(badOtpRes.status).toBe(423);
          } else {
            expect(badOtpRes.status).toBe(401);
          }
        }
      }

      // Locked LP cannot request or verify further Email OTPs while lockout window is active
      await lpOtpReqLimiter.fetch("https://limiter/reset", { method: "POST" });
      expect(
        (
          await apiReq("POST", `${ORIGIN}/api/auth/step-up/request-email-otp`, {}, {
            cookie: lpCookie,
            envOverride: envWithEmail,
          })
        ).status
      ).toBe(423);

      // 6. Concurrent AuditSequencer appends serialize cleanly (N2, M1)
      await Promise.all(
        Array.from({ length: 8 }, (_, idx) =>
          appendAuditLog(
            { ...env, ...prodEnv },
            {
              actorId: completeBody.user.id,
              actorRole: "sponsor_admin",
              action: "test.concurrent",
              targetType: "probe",
              targetId: `p-${idx}`,
              metadata: { idx },
            }
          )
        )
      );

      // 7. Full Atomic Key Rotation v1 -> v2: register -> cancel -> re-register -> activate (draining) -> reencrypt -> finalize (retired) -> v2-only anchor verification (H2, M5, L7)
      const rotWindowEnv: Partial<typeof env> = {
        ...prodEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: MASTER_KEY_V1,
      };
      await setAuditSequencerSecrets({
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: MASTER_KEY_V1,
      });
      invalidateKeyRingCache();

      const reg1 = await apiReq(
        "POST",
        `${ORIGIN}/api/admin/security/key-rotation/register`,
        { newMasterKeyConfirmation: MASTER_KEY_V2 },
        { cookie: adminCookie, envOverride: rotWindowEnv }
      );
      expect(reg1.status).toBe(200);

      // Cancel stale pending works cleanly (L7)
      expect(
        (
          await apiReq(
            "POST",
            `${ORIGIN}/api/admin/security/key-rotation/cancel`,
            {},
            { cookie: adminCookie, envOverride: rotWindowEnv }
          )
        ).status
      ).toBe(200);

      // Re-register and activate
      expect(
        (
          await apiReq(
            "POST",
            `${ORIGIN}/api/admin/security/key-rotation/register`,
            { newMasterKeyConfirmation: MASTER_KEY_V2 },
            { cookie: adminCookie, envOverride: rotWindowEnv }
          )
        ).status
      ).toBe(200);

      const actRes = await apiReq(
        "POST",
        `${ORIGIN}/api/admin/security/key-rotation/activate`,
        {},
        { cookie: adminCookie, envOverride: rotWindowEnv }
      );
      expect(actRes.status).toBe(200);
      const actBody = (await actRes.json()) as {
        drainingVersion: number;
        activeVersion: number;
        reencryptedCount: number;
        readyToFinalize: boolean;
        auditAnchorKey: string | null;
      };
      expect(actBody.drainingVersion).toBe(1);
      expect(actBody.activeVersion).toBe(2);
      expect(actBody.reencryptedCount).toBeGreaterThanOrEqual(2);
      expect(actBody.readyToFinalize).toBe(true);
      expect(actBody.auditAnchorKey).toMatch(/^audit-anchors\/seq-/);

      // Verify signed anchor header in R2 (L10)
      const r2Anchor = await env.DOCS_BUCKET.get(actBody.auditAnchorKey!);
      expect(r2Anchor).not.toBeNull();
      const firstLine = JSON.parse((await r2Anchor!.text()).split("\n")[0]!) as {
        headerSignature: string;
        signatureKeyVersion: number;
      };
      expect(firstLine.headerSignature).toMatch(/^[0-9a-f]{64}$/);
      expect(firstLine.signatureKeyVersion).toBe(2);

      // Idempotent reencrypt call during rotation_in_progress succeeds with 0 remaining
      const reencRes = await apiReq(
        "POST",
        `${ORIGIN}/api/admin/security/key-rotation/reencrypt`,
        {},
        { cookie: adminCookie, envOverride: rotWindowEnv }
      );
      expect(reencRes.status).toBe(200);

      // Finalize verifies zero remaining v1 references and transitions v1 -> retired
      const finRes = await apiReq(
        "POST",
        `${ORIGIN}/api/admin/security/key-rotation/finalize`,
        {},
        { cookie: adminCookie, envOverride: rotWindowEnv }
      );
      expect(finRes.status).toBe(200);
      const finBody = (await finRes.json()) as { retiredVersion: number; auditAnchorKey: string | null };
      expect(finBody.retiredVersion).toBe(1);

      // Remove _PREVIOUS -> system healthy on v2-only AND paginated R2-anchored audit check STILL passes (M5)!
      const v2OnlyEnv: Partial<typeof env> = {
        ...prodEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      };
      await setAuditSequencerSecrets({
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      });
      invalidateKeyRingCache();

      const adminUserRow = await env.DB.prepare("SELECT totp_secret_enc FROM users WHERE id = ?1")
        .bind(completeBody.user.id)
        .first<{ totp_secret_enc: string }>();
      expect(parseFieldKeyVersion(adminUserRow!.totp_secret_enc)).toBe(2);

      // Append one more v2 entry after retirement, then check /api/admin/security/audit-logs (M5)
      await appendAuditLog(
        { ...env, ...v2OnlyEnv },
        {
          actorId: completeBody.user.id,
          actorRole: "sponsor_admin",
          action: "test.post_retirement",
          targetType: "system",
          targetId: "ok",
          metadata: null,
        }
      );

      const postRetAuditRes = await apiReq(
        "GET",
        `${ORIGIN}/api/admin/security/audit-logs`,
        null,
        { cookie: adminCookie, envOverride: v2OnlyEnv }
      );
      expect(postRetAuditRes.status).toBe(200);
      const postRetAudit = (await postRetAuditRes.json()) as {
        chainVerification: { valid: boolean; reason?: string; verifiedFromSeq: number };
      };
      expect(postRetAudit.chainVerification.valid, postRetAudit.chainVerification.reason).toBe(true);

      // M5: Tampering D1 row at anchor.toSeq MUST fail verification even when entry_hash is untouched!
      const anchorSeqToTamper = postRetAudit.chainVerification.verifiedFromSeq - 1;
      const origAnchorRow = await env.DB.prepare(
        "SELECT metadata_json FROM audit_logs WHERE seq = ?1"
      )
        .bind(anchorSeqToTamper)
        .first<{ metadata_json: string }>();
      expect(origAnchorRow).not.toBeNull();
      await env.DB.prepare("UPDATE audit_logs SET metadata_json = '{\"tampered\":true}' WHERE seq = ?1")
        .bind(anchorSeqToTamper)
        .run();
      const tamperedAnchorD1Res = await apiReq(
        "GET",
        `${ORIGIN}/api/admin/security/audit-logs`,
        null,
        { cookie: adminCookie, envOverride: v2OnlyEnv }
      );
      expect(tamperedAnchorD1Res.status).toBe(200);
      expect(
        ((await tamperedAnchorD1Res.json()) as { chainVerification: { valid: boolean } })
          .chainVerification.valid
      ).toBe(false);
      await env.DB.prepare("UPDATE audit_logs SET metadata_json = ?1 WHERE seq = ?2")
        .bind(origAnchorRow!.metadata_json, anchorSeqToTamper)
        .run();

      // M5: Forged/unsigned R2 anchor header MUST be rejected (cannot be used to bypass chain verification)!
      const anchorsBeforeForge = await env.DOCS_BUCKET.list({ prefix: "audit-anchors/" });
      const savedAnchors: Array<{ key: string; text: string }> = [];
      for (const obj of anchorsBeforeForge.objects) {
        const fetched = await env.DOCS_BUCKET.get(obj.key);
        if (fetched) savedAnchors.push({ key: obj.key, text: await fetched.text() });
        await env.DOCS_BUCKET.delete(obj.key);
      }
      const forgedHeader = JSON.stringify({
        type: "creinvestor_audit_anchor_v1",
        anchoredAt: new Date().toISOString(),
        fromSeq: 1,
        toSeq: anchorSeqToTamper,
        startingPrevHash: "0".repeat(64),
        startingKeyVersion: 2,
        headHash: "f".repeat(64),
        headKeyVersion: 2,
        entryCount: 1,
        signatureKeyVersion: 2,
        headerSignature: "0".repeat(64),
      });
      await env.DOCS_BUCKET.put("audit-anchors/seq-000000000001-000000000001.jsonl", forgedHeader);
      const forgedAuditRes = await apiReq(
        "GET",
        `${ORIGIN}/api/admin/security/audit-logs`,
        null,
        { cookie: adminCookie, envOverride: v2OnlyEnv }
      );
      expect(forgedAuditRes.status).toBe(200);
      expect(
        ((await forgedAuditRes.json()) as { chainVerification: { valid: boolean } })
          .chainVerification.valid
      ).toBe(false);
      await env.DOCS_BUCKET.delete("audit-anchors/seq-000000000001-000000000001.jsonl");
      for (const saved of savedAnchors) {
        await env.DOCS_BUCKET.put(saved.key, saved.text);
      }

      // Clean up test R2 anchors
      const anchors = await env.DOCS_BUCKET.list({ prefix: "audit-anchors/" });
      for (const obj of anchors.objects) {
        await env.DOCS_BUCKET.delete(obj.key);
      }

      // Verify full chain with dual ring helper too
      const rotStateCheck = await resolveKeyRingState({ ...env, ...rotWindowEnv }, { bypassCache: true });
      expect(rotStateCheck.status).toBe("rotation_in_progress");
      if (rotStateCheck.status === "rotation_in_progress") {
        const { results } = await env.DB.prepare(
          `SELECT seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version
           FROM audit_logs ORDER BY seq ASC`
        ).all<{
          seq: number;
          key_version: number;
          prev_hash: string;
          entry_hash: string;
          timestamp: string;
          actor_id: string | null;
          actor_role: string | null;
          action: string;
          target_type: string;
          target_id: string | null;
          metadata_json: string;
          rotation_prev_mac: string | null;
          rotation_prev_key_version: number | null;
        }>();
        const mapped: SignedAuditChainEntry[] = results.map((r) => ({
          seq: r.seq,
          keyVersion: r.key_version,
          prevHash: r.prev_hash,
          entryHash: r.entry_hash,
          timestamp: r.timestamp,
          actorId: r.actor_id,
          actorRole: r.actor_role,
          action: r.action,
          targetType: r.target_type,
          targetId: r.target_id,
          metadataJson: r.metadata_json,
          rotationPrevMac: r.rotation_prev_mac,
          rotationPrevKeyVersion: r.rotation_prev_key_version,
        }));
        expect(
          await verifyAuditChain(rotStateCheck.ring, mapped, {
            requireRotationPrevVerification: true,
          })
        ).toEqual({ valid: true });
      }
      expect(await computeKeyFingerprint(MASTER_KEY_V2)).toMatch(/^[0-9a-f]{64}$/);
      expect((await triggerAuditAnchor({ ...env, ...v2OnlyEnv })).ok).toBe(true);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("enforces progressive delays via SQLite SecurityLimiter DO without permanent lockout", async () => {
    const key = `test-limiter:${await sha256Hex(crypto.randomUUID())}`;
    const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(key));
    for (let i = 0; i < 3; i++) {
      const res = await stub.fetch("https://limiter/hit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ windowMs: 60_000, softLimit: 3, maxDelayMs: 5_000 }),
      });
      expect(((await res.json()) as { allowed: boolean }).allowed).toBe(true);
    }
    const throttled = await stub.fetch("https://limiter/hit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ windowMs: 60_000, softLimit: 3, maxDelayMs: 5_000 }),
    });
    const throttledData = (await throttled.json()) as {
      allowed: boolean;
      retryAfterMs: number;
      requireTurnstile: boolean;
    };
    expect(throttledData.allowed).toBe(false);
    expect(throttledData.retryAfterMs).toBeGreaterThan(0);
    expect(throttledData.requireTurnstile).toBe(true);
  });
});
