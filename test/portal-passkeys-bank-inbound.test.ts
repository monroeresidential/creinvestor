import { applyD1Migrations, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { encodeBase64 } from "@server/crypto";
import type { EmailMessageBuilder } from "@server/env";
import worker, { app } from "@server/index";
import {
  extractSafePlainTextFromRawEmail,
  verifyInboundEmailAuthAndResolveSender,
} from "@server/security/inbound-email";
import { invalidateKeyRingCache } from "@server/security/keyring-runtime";
import { hashPassword } from "@server/security/password";
import { generateTotpCodeForStep, generateTotpSecret } from "@server/security/totp";
import {
  encodeBase64Url,
  isPasskeyDomainAllowed,
  verifyWebAuthnRegistration,
} from "@server/security/webauthn";
import { encryptField } from "@server/crypto";
import { resolveKeyRingState } from "@server/security/keyring-runtime";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 37 + 9) & 0xff))
);
const MASTER_KEY_V2 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (0xd1 - i * 5) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 41 + 0x33) & 0xff))
);
const CANONICAL_HOST = "portal.creinvestor.app";
const ORIGIN = `https://${CANONICAL_HOST}`;

function extractCookie(res: Response): string {
  const setCookie = res.headers.get("Set-Cookie");
  if (!setCookie) throw new Error(`Missing Set-Cookie header (status=${res.status})`);
  return setCookie.split(";")[0]!;
}

async function apiReq(
  method: string,
  path: string,
  body: Record<string, unknown> | null,
  options?: { cookie?: string; envOverride?: Partial<typeof env>; ip?: string }
): Promise<Response> {
  const url = path.startsWith("http") ? path : `${ORIGIN}${path}`;
  const headers: Record<string, string> = {
    Origin: new URL(url).origin,
    "Sec-Fetch-Site": "same-origin",
  };
  if (options?.ip) headers["CF-Connecting-IP"] = options.ip;
  let reqBody: BodyInit | undefined;
  if (body !== null) {
    headers["Content-Type"] = "application/json";
    reqBody = JSON.stringify(body);
  }
  if (options?.cookie) headers.Cookie = options.cookie;
  const req = new Request(url, { method, headers, body: reqBody });
  return app.fetch(req, { ...env, ...(options?.envOverride ?? {}) });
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

// ─────────────────────── Real WebAuthn ES256 Test Authenticator Helpers ───────────────────────

function cborUint(major: number, n: number): Uint8Array {
  const m = major << 5;
  if (n < 24) return new Uint8Array([m | n]);
  if (n < 256) return new Uint8Array([m | 24, n]);
  return new Uint8Array([m | 25, (n >> 8) & 0xff, n & 0xff]);
}

function cborInt(v: number): Uint8Array {
  return v >= 0 ? cborUint(0, v) : cborUint(1, -1 - v);
}

function cborBytes(b: Uint8Array): Uint8Array {
  const hdr = cborUint(2, b.length);
  const out = new Uint8Array(hdr.length + b.length);
  out.set(hdr, 0);
  out.set(b, hdr.length);
  return out;
}

function cborText(s: string): Uint8Array {
  const b = new TextEncoder().encode(s);
  const hdr = cborUint(3, b.length);
  const out = new Uint8Array(hdr.length + b.length);
  out.set(hdr, 0);
  out.set(b, hdr.length);
  return out;
}

function concatBytes(...arrs: Uint8Array[]): Uint8Array {
  const total = arrs.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function rawP256SigToDer(raw: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let slice = bytes.subarray(start);
    if ((slice[0]! & 0x80) !== 0) {
      const padded = new Uint8Array(slice.length + 1);
      padded.set(slice, 1);
      slice = padded;
    }
    return concatBytes(new Uint8Array([0x02, slice.length]), slice);
  };
  const r = encodeInt(raw.subarray(0, 32));
  const s = encodeInt(raw.subarray(32, 64));
  return concatBytes(new Uint8Array([0x30, r.length + s.length]), r, s);
}

async function buildFakePasskeyRegistration(options: {
  rpId: string;
  origin: string;
  challenge: string;
  credIdBytes?: Uint8Array;
  includeExtensions?: boolean;
  extraTrailingAuthBytes?: Uint8Array;
}): Promise<{
  keyPair: CryptoKeyPair;
  credentialId: string;
  attestationObject: string;
  clientDataJSON: string;
}> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey;
  const xBytes = Uint8Array.from(
    atob(jwk.x!.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (jwk.x!.length % 4)) % 4)),
    (c) => c.charCodeAt(0)
  );
  const yBytes = Uint8Array.from(
    atob(jwk.y!.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (jwk.y!.length % 4)) % 4)),
    (c) => c.charCodeAt(0)
  );

  // COSE EC2 P-256 ES256 key map: { 1: 2, 3: -7, -1: 1, -2: x, -3: y }
  const coseKey = concatBytes(
    cborUint(5, 5),
    cborInt(1),
    cborInt(2),
    cborInt(3),
    cborInt(-7),
    cborInt(-1),
    cborInt(1),
    cborInt(-2),
    cborBytes(xBytes),
    cborInt(-3),
    cborBytes(yBytes)
  );

  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(options.rpId))
  );
  // UP (0x01) | UV (0x04) | AT (0x40) | optional ED (0x80)
  const flags = new Uint8Array([options.includeExtensions ? 0xc5 : 0x45]);
  const signCount = new Uint8Array([0, 0, 0, 1]);
  const aaguid = new Uint8Array(16);
  const credIdBytes = options.credIdBytes ?? crypto.getRandomValues(new Uint8Array(24));
  const credIdLen = new Uint8Array([(credIdBytes.length >> 8) & 0xff, credIdBytes.length & 0xff]);
  const extMap = options.includeExtensions
    ? concatBytes(cborUint(5, 1), cborText("credProtect"), cborInt(2))
    : new Uint8Array(0);
  const authData = concatBytes(
    rpIdHash,
    flags,
    signCount,
    aaguid,
    credIdLen,
    credIdBytes,
    coseKey,
    extMap,
    options.extraTrailingAuthBytes ?? new Uint8Array(0)
  );

  // CBOR map { "fmt": "none", "attStmt": {}, "authData": authData }
  const attObj = concatBytes(
    cborUint(5, 3),
    cborText("fmt"),
    cborText("none"),
    cborText("attStmt"),
    cborUint(5, 0),
    cborText("authData"),
    cborBytes(authData)
  );

  const clientDataBytes = new TextEncoder().encode(
    JSON.stringify({
      type: "webauthn.create",
      challenge: options.challenge,
      origin: options.origin,
      crossOrigin: false,
    })
  );

  return {
    keyPair,
    credentialId: encodeBase64Url(credIdBytes),
    attestationObject: encodeBase64Url(attObj),
    clientDataJSON: encodeBase64Url(clientDataBytes),
  };
}

async function buildFakePasskeyAssertion(options: {
  keyPair: CryptoKeyPair;
  rpId: string;
  origin: string;
  challenge: string;
  signCount: number;
  flagsByte?: number;
}): Promise<{ authenticatorData: string; clientDataJSON: string; signature: string }> {
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(options.rpId))
  );
  const flags = new Uint8Array([options.flagsByte ?? 0x05]); // UP (0x01) | UV (0x04)
  const scBuf = new Uint8Array(4);
  new DataView(scBuf.buffer).setUint32(0, options.signCount, false);
  const authData = concatBytes(rpIdHash, flags, scBuf);

  const clientDataBytes = new TextEncoder().encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: options.challenge,
      origin: options.origin,
      crossOrigin: false,
    })
  );
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedPayload = concatBytes(authData, clientDataHash);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      options.keyPair.privateKey,
      signedPayload as unknown as BufferSource
    )
  );
  const derSig = rawP256SigToDer(rawSig);

  return {
    authenticatorData: encodeBase64Url(authData),
    clientDataJSON: encodeBase64Url(clientDataBytes),
    signature: encodeBase64Url(derSig),
  };
}

describe("Commit 7: Full Investor Portal, WebAuthn Passkeys, Bank Fraud Controls & Inbound Subdomain Email", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("blocks WebAuthn passkeys on *.workers.dev while allowing canonical custom domains", () => {
    expect(isPasskeyDomainAllowed("creinvestor.myteam.workers.dev")).toBe(false);
    expect(isPasskeyDomainAllowed("workers.dev")).toBe(false);
    expect(isPasskeyDomainAllowed("")).toBe(false);
    expect(isPasskeyDomainAllowed("portal.creinvestor.app")).toBe(true);
  });

  it("enforces strict CBOR (non-canonical ints, duplicate keys, trailing bytes) while accepting ED (0x80) WebAuthn extensions", async () => {
    const challenge = "test-challenge-cbor-0123456789";
    const clientDataJSON = encodeBase64Url(
      new TextEncoder().encode(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin: ORIGIN,
          crossOrigin: false,
        })
      )
    );

    // 1. Valid registration with ED (0x80) extension data map (`credProtect: 2`) succeeds!
    const withExt = await buildFakePasskeyRegistration({
      rpId: CANONICAL_HOST,
      origin: ORIGIN,
      challenge,
      includeExtensions: true,
    });
    const extRes = await verifyWebAuthnRegistration({
      attestationObjectB64Url: withExt.attestationObject,
      clientDataJSONB64Url: withExt.clientDataJSON,
      expectedChallenge: challenge,
      canonicalDomain: CANONICAL_HOST,
    });
    expect(extRes.ok).toBe(true);

    // 2. Trailing bytes in authenticatorData WITHOUT ED flag MUST fail!
    const withTrailingAuth = await buildFakePasskeyRegistration({
      rpId: CANONICAL_HOST,
      origin: ORIGIN,
      challenge,
      extraTrailingAuthBytes: new Uint8Array([0x00]),
    });
    const trailingAuthRes = await verifyWebAuthnRegistration({
      attestationObjectB64Url: withTrailingAuth.attestationObject,
      clientDataJSONB64Url: withTrailingAuth.clientDataJSON,
      expectedChallenge: challenge,
      canonicalDomain: CANONICAL_HOST,
    });
    expect(trailingAuthRes.ok).toBe(false);

    // 3. Trailing bytes after attestationObject CBOR map MUST fail!
    const rawValidAtt = Uint8Array.from(
      atob(withExt.attestationObject.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (withExt.attestationObject.length % 4)) % 4)),
      (c) => c.charCodeAt(0)
    );
    const trailingAttRes = await verifyWebAuthnRegistration({
      attestationObjectB64Url: encodeBase64Url(concatBytes(rawValidAtt, new Uint8Array([0x00]))),
      clientDataJSONB64Url: clientDataJSON,
      expectedChallenge: challenge,
      canonicalDomain: CANONICAL_HOST,
    });
    expect(trailingAttRes.ok).toBe(false);

    // 4. Non-canonical CBOR integer (0x18 0x05 encodes 5 with 1-byte extra instead of 0x05) MUST fail specifically for non-canonical CBOR!
    const nonCanonAtt = concatBytes(
      new Uint8Array([0xa1]), // map(1)
      cborText("fmt"),
      new Uint8Array([0x18, 0x05])
    );
    const nonCanonRes = await verifyWebAuthnRegistration({
      attestationObjectB64Url: encodeBase64Url(nonCanonAtt),
      clientDataJSONB64Url: clientDataJSON,
      expectedChallenge: challenge,
      canonicalDomain: CANONICAL_HOST,
    });
    expect(nonCanonRes.ok).toBe(false);
    if (!nonCanonRes.ok) {
      expect(nonCanonRes.reason).toContain("Non-canonical CBOR");
    }

    // 5. Duplicate CBOR map key MUST fail specifically for duplicate map key!
    const dupKeyAtt = concatBytes(
      cborUint(5, 2),
      cborText("fmt"),
      cborText("none"),
      cborText("fmt"),
      cborText("none")
    );
    const dupKeyRes = await verifyWebAuthnRegistration({
      attestationObjectB64Url: encodeBase64Url(dupKeyAtt),
      clientDataJSONB64Url: clientDataJSON,
      expectedChallenge: challenge,
      canonicalDomain: CANONICAL_HOST,
    });
    expect(dupKeyRes.ok).toBe(false);
    if (!dupKeyRes.ok) {
      expect(dupKeyRes.reason).toContain("Duplicate CBOR map key");
    }
  });

  it("verifies inbound email Authentication-Results binding (topmost Cloudflare header, DMARC/SPF+DKIM) and decodes multipart/QP/base64 MIME", () => {
    // Missing header -> rejected
    expect(
      verifyInboundEmailAuthAndResolveSender({
        headers: new Headers({ from: "liam@lp.test" }),
        envelopeFrom: "liam@lp.test",
      }).ok
    ).toBe(false);

    // Forged second Authentication-Results header appended after Cloudflare's fail header -> rejected!
    const forgedHdrs = new Headers({ from: "liam@lp.test" });
    forgedHdrs.append("authentication-results", "mx.cloudflare.net; spf=fail smtp.mailfrom=evil.test; dmarc=none");
    forgedHdrs.append("authentication-results", "forged.example; dmarc=pass header.from=lp.test");
    expect(
      verifyInboundEmailAuthAndResolveSender({
        headers: forgedHdrs,
        envelopeFrom: "liam@lp.test",
      }).ok
    ).toBe(false);

    // Comment-smuggled (dmarc=pass header.from=lp.test) -> rejected!
    expect(
      verifyInboundEmailAuthAndResolveSender({
        headers: new Headers({
          from: "liam@lp.test",
          "authentication-results": "mx.cloudflare.net; dmarc=none (dmarc=pass header.from=lp.test)",
        }),
        envelopeFrom: "liam@lp.test",
      }).ok
    ).toBe(false);

    // Envelope spoofing: DMARC passes for attacker's evil.test From:, envelope claims liam@lp.test -> authenticates attacker@evil.test (NOT liam)!
    const spoofCheck = verifyInboundEmailAuthAndResolveSender({
      headers: new Headers({
        from: "Attacker <attacker@evil.test>",
        "authentication-results": "mx.cloudflare.net; dmarc=pass header.from=evil.test; spf=fail",
      }),
      envelopeFrom: "liam@lp.test",
    });
    expect(spoofCheck).toEqual({ ok: true, authenticatedEmail: "attacker@evil.test" });

    // Valid DMARC pass bound to From: domain -> authenticates From: address
    expect(
      verifyInboundEmailAuthAndResolveSender({
        headers: new Headers({
          from: '"Liam Investor" <liam@lp.test>',
          "authentication-results": "mx.cloudflare.net; dmarc=pass (p=reject) header.from=lp.test",
        }),
        envelopeFrom: "bounces+123@mailer.example",
      })
    ).toEqual({ ok: true, authenticatedEmail: "liam@lp.test" });

    // Valid SPF+DKIM pass bound to envelope domain -> authenticates envelope address
    expect(
      verifyInboundEmailAuthAndResolveSender({
        headers: new Headers({
          from: "liam@lp.test",
          "authentication-results":
            "mx.cloudflare.net; spf=pass smtp.mailfrom=liam@lp.test; dkim=pass header.d=lp.test; dmarc=none",
        }),
        envelopeFrom: "liam@lp.test",
      })
    ).toEqual({ ok: true, authenticatedEmail: "liam@lp.test" });

    // Multipart + quoted-printable MIME extraction
    const qpMime = [
      'Content-Type: multipart/mixed; boundary="outer-b"',
      "",
      "--outer-b",
      'Content-Type: multipart/alternative; boundary="inner-b"',
      "",
      "--inner-b",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: quoted-printable",
      "",
      "Q4 distribution =3D $2,500 =\r\nreceived =E2=80=94 thank you!",
      "--inner-b--",
      "--outer-b--",
    ].join("\r\n");
    expect(extractSafePlainTextFromRawEmail(qpMime)).toBe("Q4 distribution = $2,500 received — thank you!");

    // Base64 MIME extraction
    const b64Mime = [
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: base64",
      "",
      btoa("Base64 plain reply body."),
    ].join("\r\n");
    expect(extractSafePlainTextFromRawEmail(b64Mime)).toBe("Base64 plain reply body.");
  });

  it("end-to-end: Passkeys (register/login/step-up/clone-reject), Bank Controls (step-up/alerts/dual-control/cooling-off/rotation), LP Portal (investments/CSV/sharing/sessions/email-change), and Inbound Reply Subdomain", async () => {
    const sentEmails: EmailMessageBuilder[] = [];
    const testEnv: Partial<typeof env> = {
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      SETUP_TOKEN,
      TURNSTILE_SITE_KEY: "0x4AAAAAA_c7_site",
      TURNSTILE_SECRET_KEY: "0x4AAAAAA_c7_secret",
      EMAIL: {
        send: async (msg: EmailMessageBuilder) => {
          sentEmails.push(msg);
          return { messageId: `msg-${sentEmails.length}` };
        },
      },
    };
    const fullEnv = { ...env, ...testEnv } as typeof env;
    await setAuditSequencerSecrets({ ENCRYPTION_MASTER_KEY: MASTER_KEY_V1 });
    invalidateKeyRingCache();

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const params = new URLSearchParams(typeof init?.body === "string" ? init.body : "");
      const token = params.get("response") ?? "";
      const action = token.startsWith("ts-setup") ? "setup" : "login";
      return Response.json({ success: true, hostname: CANONICAL_HOST, action });
    });

    try {
      // 1. Setup Wizard
      expect(
        (
          await apiReq(
            "POST",
            "/api/setup/domain",
            {
              setupToken: SETUP_TOKEN,
              canonicalDomain: CANONICAL_HOST,
              firmName: "Harbor CRE Partners",
              senderEmail: "ir@updates.portal.creinvestor.app",
            },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "POST",
            "/api/setup/verify-recovery-kit",
            { setupToken: SETUP_TOKEN, masterKeyConfirmation: MASTER_KEY_V1 },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      const initTotp = (await (
        await apiReq(
          "POST",
          "/api/setup/init-totp",
          { setupToken: SETUP_TOKEN, adminEmail: "admin1@harbor.test" },
          { envOverride: testEnv }
        )
      ).json()) as { secretBase32: string };
      const admin1Totp = await generateTotpCodeForStep(
        initTotp.secretBase32,
        Math.floor(Date.now() / 30_000)
      );
      const completeRes = await apiReq(
        "POST",
        "/api/setup/complete",
        {
          setupToken: SETUP_TOKEN,
          adminEmail: "admin1@harbor.test",
          adminFullName: "Admin One",
          adminPassword: "Admin-One-Password-2026!",
          totpCode: admin1Totp,
          turnstileToken: "ts-setup-c7",
        },
        { envOverride: testEnv }
      );
      expect(completeRes.status).toBe(201);
      const admin1Cookie = extractCookie(completeRes);

      // Seed Admin #2 (for dual-control bank verification), Sponsor Member (for M2 test), Investor Liam, CPA Clara, and Viewer Victor
      const nowIso = new Date().toISOString();
      const admin2Id = crypto.randomUUID();
      const staffMemberId = crypto.randomUUID();
      const liamUserId = crypto.randomUUID();
      const cpaUserId = crypto.randomUUID();
      const viewerUserId = crypto.randomUUID();
      const [a2Hash, staffHash, liamHash, cpaHash, viewerHash] = await Promise.all([
        hashPassword("Admin-Two-Password-2026!"),
        hashPassword("Staff-Member-Pass-2026!"),
        hashPassword("Liam-Portal-Pass-2026!"),
        hashPassword("Clara-Cpa-Pass-2026!"),
        hashPassword("Victor-View-Pass-2026!"),
      ]);
      const admin2Secret = generateTotpSecret();
      const staffSecret = generateTotpSecret();
      const keyState = await resolveKeyRingState(fullEnv);
      if (keyState.status !== "ok") throw new Error("Expected healthy key ring");
      const [admin2TotpEnc, staffTotpEnc] = await Promise.all([
        encryptField(keyState.ring, {
          table: "users",
          column: "totp_secret",
          rowId: admin2Id,
          plaintext: admin2Secret,
        }),
        encryptField(keyState.ring, {
          table: "users",
          column: "totp_secret",
          rowId: staffMemberId,
          plaintext: staffSecret,
        }),
      ]);

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_secret_enc, totp_secret_key_version, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'admin2@harbor.test', 'Admin Two', 'sponsor_admin', ?2, ?3, 1, 1, 1, ?4, ?4)`
        ).bind(admin2Id, a2Hash, admin2TotpEnc, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_secret_enc, totp_secret_key_version, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'member@harbor.test', 'Sponsor Member', 'sponsor_member', ?2, ?3, 1, 1, 1, ?4, ?4)`
        ).bind(staffMemberId, staffHash, staffTotpEnc, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'liam@lp.test', 'Liam Investor', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(liamUserId, liamHash, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'clara@cpa.test', 'Clara CPA', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(cpaUserId, cpaHash, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'victor@viewer.test', 'Victor Viewer', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(viewerUserId, viewerHash, nowIso),
      ]);

      // Create offering, contact, profile, holding & transactions (including formula-injection memo!)
      const off1 = (await (
        await apiReq(
          "POST",
          "/api/ledger/offerings",
          { name: "Harbor Logistics Fund", slug: "harbor-logistics", offeringRule: "506b" },
          { cookie: admin1Cookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      const cLiam = (await (
        await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: "Liam", lastName: "Investor", email: "liam@lp.test", status: "active_investor" },
          { cookie: admin1Cookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      await env.DB.prepare("UPDATE contacts SET user_id = ?1 WHERE id = ?2").bind(liamUserId, cLiam.id).run();
      const pLiam = (await (
        await apiReq(
          "POST",
          `/api/crm/contacts/${cLiam.id}/profiles`,
          { profileName: "Liam Ventures LLC", entityType: "llc", legalName: "Liam Ventures LLC" },
          { cookie: admin1Cookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      const hLiam = (await (
        await apiReq(
          "POST",
          "/api/ledger/holdings",
          { offeringId: off1.id, profileId: pLiam.id, committedCents: 10_000_000 },
          { cookie: admin1Cookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      await apiReq(
        "POST",
        "/api/ledger/transactions",
        {
          holdingId: hLiam.id,
          txType: "contribution",
          amountCents: 10_000_000,
          effectiveDate: "2025-02-01",
          status: "posted",
        },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      await apiReq(
        "POST",
        "/api/ledger/transactions",
        {
          holdingId: hLiam.id,
          txType: "distribution",
          amountCents: 250_000,
          effectiveDate: "2025-07-01",
          status: "posted",
          memo: "=HYPERLINK(\"http://evil.test\",\"click\")",
        },
        { cookie: admin1Cookie, envOverride: testEnv }
      );

      // 2. WebAuthn Passkeys: Register, Block Email-OTP Downgrade, Login, Clone Reject, Step-Up!
      const liamLogin1 = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "liam@lp.test", password: "Liam-Portal-Pass-2026!", turnstileToken: "ts-login-1" },
        { envOverride: testEnv }
      );
      let liamCookie = extractCookie(liamLogin1);
      // Create a 2nd session so we can test active sessions list & revoke-others later
      const liamLogin2 = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "liam@lp.test", password: "Liam-Portal-Pass-2026!", turnstileToken: "ts-login-2" },
        { envOverride: testEnv }
      );
      const liamSecondCookie = extractCookie(liamLogin2);

      // Passkey registration requires fresh step-up -> 403 before step-up!
      expect(
        (
          await apiReq("POST", "/api/auth/passkeys/register/options", {}, {
            cookie: liamCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(403);

      // Step-up via Email OTP (allowed only while Liam has 0 passkeys & no TOTP)
      sentEmails.length = 0;
      await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, { cookie: liamCookie, envOverride: testEnv });
      const liamOtp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
      const liamStepUp = await apiReq(
        "POST",
        "/api/auth/step-up/verify",
        { method: "email_otp", code: liamOtp },
        { cookie: liamCookie, envOverride: testEnv }
      );
      liamCookie = extractCookie(liamStepUp);

      // Register REAL P-256 Passkey bound to canonicalDomain
      const regOptRes = await apiReq("POST", "/api/auth/passkeys/register/options", { nickname: "Touch ID" }, {
        cookie: liamCookie,
        envOverride: testEnv,
      });
      expect(regOptRes.status).toBe(200);
      const regOpt = (await regOptRes.json()) as {
        challengeId: string;
        options: { challenge: string; rp: { id: string } };
      };
      expect(regOpt.options.rp.id).toBe(CANONICAL_HOST);

      const fakePk = await buildFakePasskeyRegistration({
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: regOpt.options.challenge,
      });
      const regVerifyRes = await apiReq(
        "POST",
        "/api/auth/passkeys/register/verify",
        {
          challengeId: regOpt.challengeId,
          nickname: "Touch ID",
          attestationObject: fakePk.attestationObject,
          clientDataJSON: fakePk.clientDataJSON,
        },
        { cookie: liamCookie, envOverride: testEnv }
      );
      expect(regVerifyRes.status).toBe(201);

      // Now that Liam has a Passkey enrolled, Email-OTP step-up downgrade MUST be blocked (403)!
      expect(
        (
          await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, {
            cookie: liamCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(403);

      // Public Passkey Login: options MUST NOT leak allowCredentials (no account enumeration - Low #9)
      const loginOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", { email: "liam@lp.test" }, { envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string; allowCredentials?: unknown } };
      expect(loginOpt.options.allowCredentials).toBeUndefined();

      // Route-level negative WebAuthn checks: wrong origin (401), wrong rpIdHash (401), missing UV (401), JSON null clientDataJSON (401, not 500!)
      const badOriginOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", {}, { envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const badOriginAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: "https://evil.example",
        challenge: badOriginOpt.options.challenge,
        signCount: 2,
      });
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/login/verify",
            { challengeId: badOriginOpt.challengeId, credentialId: fakePk.credentialId, ...badOriginAssertion },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(401);

      const badRpOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", {}, { envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const badRpAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: "evil.example",
        origin: ORIGIN,
        challenge: badRpOpt.options.challenge,
        signCount: 2,
      });
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/login/verify",
            { challengeId: badRpOpt.challengeId, credentialId: fakePk.credentialId, ...badRpAssertion },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(401);

      const noUvOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", {}, { envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const noUvAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: noUvOpt.options.challenge,
        signCount: 2,
        flagsByte: 0x01, // UP only, missing UV!
      });
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/login/verify",
            { challengeId: noUvOpt.challengeId, credentialId: fakePk.credentialId, ...noUvAssertion },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(401);

      const nullJsonOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", {}, { envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/login/verify",
            {
              challengeId: nullJsonOpt.challengeId,
              credentialId: fakePk.credentialId,
              authenticatorData: noUvAssertion.authenticatorData,
              clientDataJSON: encodeBase64Url(new TextEncoder().encode("                null")),
              signature: noUvAssertion.signature,
            },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(401);

      const assertion1 = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: loginOpt.options.challenge,
        signCount: 2,
      });
      const pkLoginRes = await apiReq(
        "POST",
        "/api/auth/passkeys/login/verify",
        {
          challengeId: loginOpt.challengeId,
          credentialId: fakePk.credentialId,
          ...assertion1,
        },
        { envOverride: testEnv }
      );
      expect(pkLoginRes.status).toBe(200);
      liamCookie = extractCookie(pkLoginRes);

      // Duplicate credential registration MUST return 409!
      const dupRegOptRes = await apiReq(
        "POST",
        "/api/auth/passkeys/register/options",
        {},
        { cookie: liamCookie, envOverride: testEnv }
      );
      expect(dupRegOptRes.status).toBe(200);
      const dupRegOpt = (await dupRegOptRes.json()) as { challengeId: string; options: { challenge: string } };
      const dupCredBytes = Uint8Array.from(
        atob(
          fakePk.credentialId.replace(/-/g, "+").replace(/_/g, "/") +
            "==".slice(0, (4 - (fakePk.credentialId.length % 4)) % 4)
        ),
        (c) => c.charCodeAt(0)
      );
      const dupPk = await buildFakePasskeyRegistration({
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: dupRegOpt.options.challenge,
        credIdBytes: dupCredBytes,
      });
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/register/verify",
            {
              challengeId: dupRegOpt.challengeId,
              nickname: "Duplicate Key",
              attestationObject: dupPk.attestationObject,
              clientDataJSON: dupPk.clientDataJSON,
            },
            { cookie: liamCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(409);

      // MAX_PASSKEYS_PER_USER (10):
      // (a) With 9 total passkeys, register/options succeeds, then a concurrent 10th passkey arrives -> atomic verify guard MUST reject 400!
      // (b) With 10 total passkeys, register/options itself MUST reject 400!
      const seededPkIds: string[] = [];
      for (let i = 0; i < 8; i++) {
        const pid = crypto.randomUUID();
        seededPkIds.push(pid);
        await env.DB.prepare(
          `INSERT INTO passkeys (id, user_id, credential_id, public_key_spki_b64, algorithm, sign_count, nickname, created_at)
           VALUES (?1, ?2, ?3, 'AAAA', -7, 0, ?4, ?5)`
        )
          .bind(pid, liamUserId, `seeded-cred-${i}`, `Seeded ${i}`, nowIso)
          .run();
      }
      const raceOptRes = await apiReq(
        "POST",
        "/api/auth/passkeys/register/options",
        {},
        { cookie: liamCookie, envOverride: testEnv }
      );
      expect(raceOptRes.status).toBe(200);
      const maxRegOpt = (await raceOptRes.json()) as { challengeId: string; options: { challenge: string } };
      const tenthId = crypto.randomUUID();
      seededPkIds.push(tenthId);
      await env.DB.prepare(
        `INSERT INTO passkeys (id, user_id, credential_id, public_key_spki_b64, algorithm, sign_count, nickname, created_at)
         VALUES (?1, ?2, 'seeded-cred-9', 'AAAA', -7, 0, 'Seeded 9', ?3)`
      )
        .bind(tenthId, liamUserId, nowIso)
        .run();
      const extraPk = await buildFakePasskeyRegistration({
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: maxRegOpt.options.challenge,
      });
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/register/verify",
            {
              challengeId: maxRegOpt.challengeId,
              nickname: "11th Key",
              attestationObject: extraPk.attestationObject,
              clientDataJSON: extraPk.clientDataJSON,
            },
            { cookie: liamCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/register/options",
            {},
            { cookie: liamCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);
      for (const pid of seededPkIds) {
        await env.DB.prepare("DELETE FROM passkeys WHERE id = ?1").bind(pid).run();
      }
      await env.DB.prepare("UPDATE users SET passkey_count = 1 WHERE id = ?1").bind(liamUserId).run();

      // M6: Pending-MFA passkey-only investor signing in with password gets allowedMfaMethods: ["passkey"] and completes MFA via /passkeys/step-up/*!
      const liamPwMfaLogin = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "liam@lp.test", password: "Liam-Portal-Pass-2026!", turnstileToken: "ts-pw-mfa" },
        { envOverride: testEnv }
      );
      expect(liamPwMfaLogin.status).toBe(200);
      const liamPwMfaBody = (await liamPwMfaLogin.json()) as { mfaRequired: boolean; allowedMfaMethods: string[] };
      expect(liamPwMfaBody.mfaRequired).toBe(true);
      expect(liamPwMfaBody.allowedMfaMethods).toContain("passkey");
      const pendingMfaCookie = extractCookie(liamPwMfaLogin);
      const pendingOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/step-up/options", {}, { cookie: pendingMfaCookie, envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const pendingAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: pendingOpt.options.challenge,
        signCount: 3,
      });
      const pendingVerify = await apiReq(
        "POST",
        "/api/auth/passkeys/step-up/verify",
        { challengeId: pendingOpt.challengeId, credentialId: fakePk.credentialId, ...pendingAssertion },
        { cookie: pendingMfaCookie, envOverride: testEnv }
      );
      expect(pendingVerify.status).toBe(200);
      liamCookie = extractCookie(pendingVerify);

      // Clone detection: re-authenticating with non-advancing signCount=3 MUST fail 401!
      const cloneOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", {}, { envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const cloneAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: cloneOpt.options.challenge,
        signCount: 3,
      });
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/passkeys/login/verify",
            {
              challengeId: cloneOpt.challengeId,
              credentialId: fakePk.credentialId,
              ...cloneAssertion,
            },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(401);

      // Passkey Step-Up (signCount=4) works cleanly after expiring step-up!
      await env.DB.prepare("UPDATE sessions SET step_up_verified_at = NULL, step_up_method = NULL WHERE user_id = ?1")
        .bind(liamUserId)
        .run();
      const suOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/step-up/options", {}, { cookie: liamCookie, envOverride: testEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const suAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: suOpt.options.challenge,
        signCount: 4,
      });
      const suVerify = await apiReq(
        "POST",
        "/api/auth/passkeys/step-up/verify",
        {
          challengeId: suOpt.challengeId,
          credentialId: fakePk.credentialId,
          ...suAssertion,
        },
        { cookie: liamCookie, envOverride: testEnv }
      );
      expect(suVerify.status).toBe(200);
      liamCookie = extractCookie(suVerify);

      // 3. Bank Accounts: Encryption, Step-Up, Alerts, Dual Control (`verified_by !== entered_by`), Cooling-Off, & Key Rotation!
      // Invalid ABA routing rejected (400)
      expect(
        (
          await apiReq(
            "POST",
            "/api/bank-accounts",
            {
              profileId: pLiam.id,
              bankName: "First Republic",
              accountHolderName: "Liam Ventures LLC",
              accountType: "checking",
              routingNumber: "123456789",
              accountNumber: "9876543210",
            },
            { cookie: admin1Cookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);

      // Admin #1 enters bank details on Liam's profile -> alerts BOTH investor AND sponsor_admins!
      sentEmails.length = 0;
      const bankCreateRes = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: pLiam.id,
          bankName: "JPMorgan Chase",
          accountHolderName: "Liam Ventures LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "445566778899",
        },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(bankCreateRes.status).toBe(201);
      const bankCreated = (await bankCreateRes.json()) as {
        id: string;
        version: number;
        updatedAt: string;
        accountLast4: string;
        payoutEligible: boolean;
      };
      expect(bankCreated.version).toBe(1);
      expect(bankCreated.payoutEligible).toBe(false);
      // Immediate fraud alerts sent to investor + both sponsor_admins (and NEVER contain full account/routing numbers!)
      const alertRecipients = sentEmails.map((m) => m.to);
      expect(alertRecipients).toContain("liam@lp.test");
      expect(alertRecipients).toContain("admin1@harbor.test");
      expect(alertRecipients).toContain("admin2@harbor.test");
      expect(sentEmails.every((m) => !(m.text ?? "").includes("445566778899"))).toBe(true);

      // H1: Verify rejects missing fields (400), stale PATCH returns 409, and verify after a real PATCH returns 409!
      expect(
        (
          await apiReq("POST", `/api/bank-accounts/${bankCreated.id}/verify`, {}, {
            cookie: admin1Cookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(400);

      // Real PATCH updates account number & bumps version 1 -> 2
      const bankPatchRes = await apiReq(
        "PATCH",
        `/api/bank-accounts/${bankCreated.id}`,
        { accountNumber: "445566779999", expectedVersion: bankCreated.version },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(bankPatchRes.status).toBe(200);
      const bankPatched = (await bankPatchRes.json()) as {
        version: number;
        updatedAt: string;
        accountLast4: string;
      };
      expect(bankPatched.version).toBe(2);
      expect(bankPatched.accountLast4).toBe("9999");

      // Concurrent/stale PATCH using old version 1 MUST fail 409!
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/bank-accounts/${bankCreated.id}`,
            { bankName: "Stale Bank Name", expectedVersion: bankCreated.version },
            { cookie: admin1Cookie, envOverride: testEnv }
          )
        ).status
      ).toBe(409);

      // Verify using pre-PATCH version/timestamp/last4 MUST fail 409 STALE_BANK_VERSION!
      const staleVerifyRes = await apiReq(
        "POST",
        `/api/bank-accounts/${bankCreated.id}/verify`,
        {
          expectedVersion: bankCreated.version,
          expectedUpdatedAt: bankCreated.updatedAt,
          expectedAccountLast4: bankCreated.accountLast4,
        },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(staleVerifyRes.status).toBe(409);
      expect(((await staleVerifyRes.json()) as { code: string }).code).toBe("STALE_BANK_VERSION");

      // Dual control: Admin #1 CANNOT verify the bank account Admin #1 patched -> 403 DUAL_CONTROL_VIOLATION!
      const selfVerifyRes = await apiReq(
        "POST",
        `/api/bank-accounts/${bankCreated.id}/verify`,
        {
          expectedVersion: bankPatched.version,
          expectedUpdatedAt: bankPatched.updatedAt,
          expectedAccountLast4: bankPatched.accountLast4,
        },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(selfVerifyRes.status).toBe(403);
      expect(((await selfVerifyRes.json()) as { code: string }).code).toBe("DUAL_CONTROL_VIOLATION");

      // Admin #2 logs in with TOTP and verifies exact reviewed version -> succeeds 200, STILL held during 72h cooling-off!
      const a2Login = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "admin2@harbor.test", password: "Admin-Two-Password-2026!", turnstileToken: "ts-a2" },
        { envOverride: testEnv }
      );
      let admin2Cookie = extractCookie(a2Login);
      const a2Mfa = await apiReq(
        "POST",
        "/api/auth/mfa/verify",
        {
          method: "totp",
          code: await generateTotpCodeForStep(admin2Secret, Math.floor(Date.now() / 30_000)),
        },
        { cookie: admin2Cookie, envOverride: testEnv }
      );
      admin2Cookie = extractCookie(a2Mfa);

      const a2VerifyRes = await apiReq(
        "POST",
        `/api/bank-accounts/${bankCreated.id}/verify`,
        {
          expectedVersion: bankPatched.version,
          expectedUpdatedAt: bankPatched.updatedAt,
          expectedAccountLast4: bankPatched.accountLast4,
        },
        { cookie: admin2Cookie, envOverride: testEnv }
      );
      expect(a2VerifyRes.status).toBe(200);
      expect(((await a2VerifyRes.json()) as { payoutEligible: boolean }).payoutEligible).toBe(false);

      // Viewer share MUST be denied bank changes (403)!
      const viewerShareRes = await apiReq(
        "POST",
        `/api/crm/profiles/${pLiam.id}/shares`,
        { sharedWithUserId: viewerUserId, permission: "viewer" },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(viewerShareRes.status).toBe(201);
      const viewerShareId = ((await viewerShareRes.json()) as { id: string }).id;
      const victorLogin = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "victor@viewer.test", password: "Victor-View-Pass-2026!", turnstileToken: "ts-vic" },
        { envOverride: testEnv }
      );
      let victorCookie = extractCookie(victorLogin);
      sentEmails.length = 0;
      await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, { cookie: victorCookie, envOverride: testEnv });
      const vicOtp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
      victorCookie = extractCookie(
        await apiReq("POST", "/api/auth/step-up/verify", { method: "email_otp", code: vicOtp }, { cookie: victorCookie, envOverride: testEnv })
      );
      expect(
        (
          await apiReq(
            "POST",
            "/api/bank-accounts",
            {
              profileId: pLiam.id,
              bankName: "Viewer Bank",
              accountHolderName: "Liam Ventures LLC",
              accountType: "checking",
              routingNumber: "021000021",
              accountNumber: "111122223333",
            },
            { cookie: victorCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(403);
      await apiReq("DELETE", `/api/crm/profiles/${pLiam.id}/shares/${viewerShareId}`, null, {
        cookie: admin1Cookie,
        envOverride: testEnv,
      });

      // M2 REAL TEST: Admin #1 grants `co_signer` to Victor -> Victor enters bank details (recorded as sponsor_member + sponsor_delegate_user_id=admin1) -> Admin #1 CANNOT verify EVEN AFTER revoking Victor's share -> Admin #2 CAN verify!
      const coSignerShareRes = await apiReq(
        "POST",
        `/api/crm/profiles/${pLiam.id}/shares`,
        { sharedWithUserId: viewerUserId, permission: "co_signer" },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(coSignerShareRes.status).toBe(201);
      const coSignerShareId = ((await coSignerShareRes.json()) as { id: string }).id;

      const coSignerBankRes = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: pLiam.id,
          bankName: "JPMorgan Chase",
          accountHolderName: "Liam Ventures LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "445566778899",
        },
        { cookie: victorCookie, envOverride: testEnv }
      );
      expect(coSignerBankRes.status).toBe(201);
      const coSignerBank = (await coSignerBankRes.json()) as {
        id: string;
        version: number;
        updatedAt: string;
        accountLast4: string;
      };
      const admin1Row = await env.DB.prepare("SELECT id FROM users WHERE email = 'admin1@harbor.test'")
        .first<{ id: string }>();
      const coSignerRow = await env.DB.prepare(
        "SELECT entered_by_role, sponsor_delegate_user_id FROM bank_accounts WHERE id = ?1"
      )
        .bind(coSignerBank.id)
        .first<{ entered_by_role: string; sponsor_delegate_user_id: string | null }>();
      expect(coSignerRow?.entered_by_role).toBe("sponsor_member");
      expect(coSignerRow?.sponsor_delegate_user_id).toBe(admin1Row?.id);

      // Admin #1 (the grantor) CANNOT verify (403 DUAL_CONTROL_VIOLATION)!
      expect(
        (
          await apiReq(
            "POST",
            `/api/bank-accounts/${coSignerBank.id}/verify`,
            {
              expectedVersion: coSignerBank.version,
              expectedUpdatedAt: coSignerBank.updatedAt,
              expectedAccountLast4: coSignerBank.accountLast4,
            },
            { cookie: admin1Cookie, envOverride: testEnv }
          )
        ).status
      ).toBe(403);

      // Admin #1 REVOKES Victor's co_signer share and tries to verify again -> STILL 403 DUAL_CONTROL_VIOLATION!
      expect(
        (
          await apiReq("DELETE", `/api/crm/profiles/${pLiam.id}/shares/${coSignerShareId}`, null, {
            cookie: admin1Cookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(200);
      const afterRevokeVerify = await apiReq(
        "POST",
        `/api/bank-accounts/${coSignerBank.id}/verify`,
        {
          expectedVersion: coSignerBank.version,
          expectedUpdatedAt: coSignerBank.updatedAt,
          expectedAccountLast4: coSignerBank.accountLast4,
        },
        { cookie: admin1Cookie, envOverride: testEnv }
      );
      expect(afterRevokeVerify.status).toBe(403);
      expect(((await afterRevokeVerify.json()) as { code: string }).code).toBe("DUAL_CONTROL_VIOLATION");

      // Admin #2 verifies Victor's bank account -> 200!
      expect(
        (
          await apiReq(
            "POST",
            `/api/bank-accounts/${coSignerBank.id}/verify`,
            {
              expectedVersion: coSignerBank.version,
              expectedUpdatedAt: coSignerBank.updatedAt,
              expectedAccountLast4: coSignerBank.accountLast4,
            },
            { cookie: admin2Cookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      const activeBankId = coSignerBank.id;

      // M2: sponsor_member MUST be denied `/api/portal/profiles/:id/shares` (owner-only -> 403)!
      const staffLogin = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "member@harbor.test", password: "Staff-Member-Pass-2026!", turnstileToken: "ts-st" },
        { envOverride: testEnv }
      );
      let staffCookie = extractCookie(staffLogin);
      staffCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/mfa/verify",
          { method: "totp", code: await generateTotpCodeForStep(staffSecret, Math.floor(Date.now() / 30_000)) },
          { cookie: staffCookie, envOverride: testEnv }
        )
      );
      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/profiles/${pLiam.id}/shares`,
            { sharedWithEmail: "clara@cpa.test", permission: "co_signer" },
            { cookie: staffCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(403);

      // Once cooling-off expires -> payoutEligible becomes true!
      await env.DB.prepare("UPDATE bank_accounts SET cooling_off_until = '2020-01-01T00:00:00.000Z' WHERE id = ?1")
        .bind(activeBankId)
        .run();
      const bankList = (await (
        await apiReq("GET", "/api/bank-accounts", null, { cookie: liamCookie, envOverride: testEnv })
      ).json()) as { bankAccounts: Array<{ id: string; payoutEligible: boolean }> };
      expect(bankList.bankAccounts[0]!.payoutEligible).toBe(true);

      // Key rotation v1 -> v2 re-encrypts bank_accounts & reveal still decrypts under v2-only!
      const rotEnv: Partial<typeof env> = {
        ...testEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: MASTER_KEY_V1,
      };
      await setAuditSequencerSecrets({
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: MASTER_KEY_V1,
      });
      invalidateKeyRingCache();
      expect(
        (
          await apiReq(
            "POST",
            "/api/admin/security/key-rotation/register",
            { newMasterKeyConfirmation: MASTER_KEY_V2 },
            { cookie: admin1Cookie, envOverride: rotEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (await apiReq("POST", "/api/admin/security/key-rotation/activate", {}, { cookie: admin1Cookie, envOverride: rotEnv }))
          .status
      ).toBe(200);
      expect(
        (await apiReq("POST", "/api/admin/security/key-rotation/finalize", {}, { cookie: admin1Cookie, envOverride: rotEnv }))
          .status
      ).toBe(200);

      const v2OnlyEnv: Partial<typeof env> = {
        ...testEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      };
      await setAuditSequencerSecrets({ ENCRYPTION_MASTER_KEY: MASTER_KEY_V2 });
      invalidateKeyRingCache();

      const revealBank = await apiReq(
        "POST",
        `/api/bank-accounts/${activeBankId}/reveal`,
        {},
        { cookie: admin1Cookie, envOverride: v2OnlyEnv }
      );
      expect(revealBank.status).toBe(200);
      expect(await revealBank.json()).toMatchObject({
        routingNumber: "021000021",
        accountNumber: "445566778899",
      });

      // 4. Full LP Portal: Investments, Formula-Safe CSV Export, Self-Service Profile Sharing, Contact Sponsor, Active Sessions!
      const invRes = await apiReq("GET", "/api/portal/investments", null, {
        cookie: liamCookie,
        envOverride: v2OnlyEnv,
      });
      expect(invRes.status).toBe(200);
      expect(((await invRes.json()) as { summary: { totalDistributionsCents: number } }).summary.totalDistributionsCents).toBe(
        250_000
      );

      const csvRes = await apiReq("GET", "/api/portal/distributions/export.csv?year=2025", null, {
        cookie: liamCookie,
        envOverride: v2OnlyEnv,
      });
      expect(csvRes.status).toBe(200);
      const csvText = await csvRes.text();
      expect(csvText).toContain("'=HYPERLINK"); // Formula injection neutralized!

      // Owner-only self-service Profile Sharing: Liam grants `cpa_tax_only` to Clara CPA
      const shareRes = await apiReq(
        "POST",
        `/api/portal/profiles/${pLiam.id}/shares`,
        { sharedWithEmail: "clara@cpa.test", permission: "cpa_tax_only" },
        { cookie: liamCookie, envOverride: v2OnlyEnv }
      );
      expect(shareRes.status).toBe(201);
      const shareId = ((await shareRes.json()) as { id: string }).id;

      // Clara (`cpa_tax_only`) cannot view bank accounts, cannot manage shares, and gets empty investments!
      const cpaLogin = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "clara@cpa.test", password: "Clara-Cpa-Pass-2026!", turnstileToken: "ts-cpa" },
        { envOverride: v2OnlyEnv }
      );
      const cpaCookie = extractCookie(cpaLogin);
      expect(
        ((await (await apiReq("GET", "/api/bank-accounts", null, { cookie: cpaCookie, envOverride: v2OnlyEnv })).json()) as {
          bankAccounts: unknown[];
        }).bankAccounts
      ).toHaveLength(0);
      expect(
        (await apiReq("GET", `/api/portal/profiles/${pLiam.id}/shares`, null, { cookie: cpaCookie, envOverride: v2OnlyEnv }))
          .status
      ).toBe(403);
      // Liam revokes share cleanly
      expect(
        (
          await apiReq("DELETE", `/api/portal/profiles/${pLiam.id}/shares/${shareId}`, null, {
            cookie: liamCookie,
            envOverride: v2OnlyEnv,
          })
        ).status
      ).toBe(200);

      // Contact Sponsor validates offeringId (404 on unknown UUID) and logs CRM activity when valid!
      expect(
        (
          await apiReq(
            "POST",
            "/api/portal/contact-sponsor",
            {
              subject: "Invalid offering check",
              message: "Checking offering validation",
              offeringId: "00000000-0000-4000-8000-000000000099",
            },
            { cookie: liamCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(404);
      const msgRes = await apiReq(
        "POST",
        "/api/portal/contact-sponsor",
        { subject: "Wire timing question", message: "When do Q3 distributions wire?" },
        { cookie: liamCookie, envOverride: v2OnlyEnv }
      );
      expect(msgRes.status).toBe(201);

      // Active sessions list & revoke-others revokes Liam's 2nd session immediately!
      const sessList = (await (
        await apiReq("GET", "/api/auth/sessions", null, { cookie: liamCookie, envOverride: v2OnlyEnv })
      ).json()) as { sessions: Array<{ id: string; isCurrent: boolean }> };
      expect(sessList.sessions.length).toBeGreaterThanOrEqual(2);
      expect(
        (
          await apiReq("POST", "/api/auth/sessions/revoke-others", {}, {
            cookie: liamCookie,
            envOverride: v2OnlyEnv,
          })
        ).status
      ).toBe(200);
      expect(
        (await apiReq("GET", "/api/auth/sessions", null, { cookie: liamSecondCookie, envOverride: v2OnlyEnv })).status
      ).toBe(401);

      // M7: Portal AND CRM PATCH /profiles/:id BOTH require step-up, set check-payout cooling-off, expose hold in GET endpoints, and alert investor + ALL sponsor_admins!
      await env.DB.prepare("UPDATE sessions SET step_up_verified_at = '2020-01-01T00:00:00.000Z' WHERE user_id = ?1")
        .bind(liamUserId)
        .run();
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/portal/profiles/${pLiam.id}`,
            { addressLine1: "Blocked Without StepUp" },
            { cookie: liamCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);

      // Re-verify Liam step-up with passkey (signCount=5)
      const su2Opt = (await (
        await apiReq("POST", "/api/auth/passkeys/step-up/options", {}, { cookie: liamCookie, envOverride: v2OnlyEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const su2Assertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: su2Opt.options.challenge,
        signCount: 5,
      });
      liamCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/passkeys/step-up/verify",
          { challengeId: su2Opt.challengeId, credentialId: fakePk.credentialId, ...su2Assertion },
          { cookie: liamCookie, envOverride: v2OnlyEnv }
        )
      );

      sentEmails.length = 0;
      const addrPatch = await apiReq(
        "PATCH",
        `/api/portal/profiles/${pLiam.id}`,
        { addressLine1: "500 Harbor Blvd", distributionPreference: "check" },
        { cookie: liamCookie, envOverride: v2OnlyEnv }
      );
      expect(addrPatch.status).toBe(200);
      expect(((await addrPatch.json()) as { payoutCoolingOffUntil: string }).payoutCoolingOffUntil).toBeTruthy();
      expect(sentEmails.map((m) => m.to)).toContain("liam@lp.test");
      expect(sentEmails.map((m) => m.to)).toContain("admin1@harbor.test");
      expect(sentEmails.map((m) => m.to)).toContain("admin2@harbor.test");

      // M7 CRM route: sponsor_member with expired step-up is blocked (403); with fresh step-up updates address, sets cooling-off & alerts investor + all admins!
      await env.DB.prepare(
        "UPDATE sessions SET step_up_verified_at = '2020-01-01T00:00:00.000Z' WHERE user_id IN (SELECT id FROM users WHERE email = 'member@harbor.test')"
      ).run();
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/crm/profiles/${pLiam.id}`,
            { addressLine1: "Attacker PO Box", distributionPreference: "check" },
            { cookie: staffCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);

      // Refresh staff step-up via TOTP (advance by 1 window to avoid replay)
      const staffFreshStep = Math.floor(Date.now() / 30_000) + 1;
      await env.DB.prepare("UPDATE users SET totp_last_used_step = ?1 WHERE email = 'member@harbor.test'")
        .bind(staffFreshStep - 2)
        .run();
      const staffStepRes = await apiReq(
        "POST",
        "/api/auth/step-up/verify",
        { method: "totp", code: await generateTotpCodeForStep(staffSecret, Math.floor(Date.now() / 30_000)) },
        { cookie: staffCookie, envOverride: v2OnlyEnv }
      );
      expect(staffStepRes.status).toBe(200);
      staffCookie = extractCookie(staffStepRes);

      sentEmails.length = 0;
      const crmAddrPatch = await apiReq(
        "PATCH",
        `/api/crm/profiles/${pLiam.id}`,
        { addressLine1: "600 Bay Street", distributionPreference: "check" },
        { cookie: staffCookie, envOverride: v2OnlyEnv }
      );
      expect(crmAddrPatch.status).toBe(200);
      expect(((await crmAddrPatch.json()) as { payoutCoolingOffUntil: string }).payoutCoolingOffUntil).toBeTruthy();
      expect(sentEmails.map((m) => m.to)).toContain("liam@lp.test");
      expect(sentEmails.map((m) => m.to)).toContain("admin1@harbor.test");
      expect(sentEmails.map((m) => m.to)).toContain("admin2@harbor.test");

      // Confirm GET /api/crm/profiles, GET /api/crm/contacts/:id, and GET /api/portal/profiles all expose payout_address_cooling_off_until & check payout hold!
      const crmProfilesList = (await (
        await apiReq("GET", "/api/crm/profiles", null, { cookie: admin1Cookie, envOverride: v2OnlyEnv })
      ).json()) as {
        profiles: Array<{ id: string; payout_address_cooling_off_until: string | null; check_payout_eligible: boolean }>;
      };
      const crmLiamProf = crmProfilesList.profiles.find((p) => p.id === pLiam.id)!;
      expect(crmLiamProf.payout_address_cooling_off_until).toBeTruthy();
      expect(crmLiamProf.check_payout_eligible).toBe(false);

      const crmContactDetail = (await (
        await apiReq("GET", `/api/crm/contacts/${cLiam.id}`, null, { cookie: admin1Cookie, envOverride: v2OnlyEnv })
      ).json()) as {
        profiles: Array<{ id: string; payout_address_cooling_off_until: string | null; check_payout_eligible: boolean }>;
      };
      const contactLiamProf = crmContactDetail.profiles.find((p) => p.id === pLiam.id)!;
      expect(contactLiamProf.payout_address_cooling_off_until).toBeTruthy();
      expect(contactLiamProf.check_payout_eligible).toBe(false);

      const portalProfilesList = (await (
        await apiReq("GET", "/api/portal/profiles", null, { cookie: liamCookie, envOverride: v2OnlyEnv })
      ).json()) as {
        profiles: Array<{ id: string; checkPayoutEligible: boolean; payoutEligible: boolean }>;
      };
      const portalLiamProf = portalProfilesList.profiles.find((p) => p.id === pLiam.id)!;
      expect(portalLiamProf.checkPayoutEligible).toBe(false);
      expect(portalLiamProf.payoutEligible).toBe(false);

      // Once address cooling-off expires -> checkPayoutEligible & payoutEligible both become true!
      await env.DB.prepare(
        "UPDATE investor_profiles SET payout_address_cooling_off_until = '2020-01-01T00:00:00.000Z' WHERE id = ?1"
      )
        .bind(pLiam.id)
        .run();
      const portalProfilesAfter = (await (
        await apiReq("GET", "/api/portal/profiles", null, { cookie: liamCookie, envOverride: v2OnlyEnv })
      ).json()) as {
        profiles: Array<{ id: string; checkPayoutEligible: boolean; payoutEligible: boolean }>;
      };
      expect(portalProfilesAfter.profiles.find((p) => p.id === pLiam.id)?.checkPayoutEligible).toBe(true);
      expect(portalProfilesAfter.profiles.find((p) => p.id === pLiam.id)?.payoutEligible).toBe(true);

      // 5. Dual-Confirmed Email Change + Stale Request Protection (M3) + Investor-Only Admin Recovery (M4/M6)!
      // First start a stale request that will be invalidated by admin recovery, then test normal dual-confirmed flow!
      sentEmails.length = 0;
      const ecReq = await apiReq(
        "POST",
        "/api/auth/email-change/request",
        { newEmail: "liam.new@lp.test" },
        { cookie: liamCookie, envOverride: v2OnlyEnv }
      );
      expect(ecReq.status).toBe(200);
      expect(sentEmails).toHaveLength(2);
      const oldToken = decodeURIComponent(
        /#token=([^\s"']+)/.exec(sentEmails.find((e) => e.to === "liam@lp.test")!.text ?? "")![1]!
      );
      const newToken = decodeURIComponent(
        /#token=([^\s"']+)/.exec(sentEmails.find((e) => e.to === "liam.new@lp.test")!.text ?? "")![1]!
      );

      // Confirm ONLY old side -> completed: false, email NOT changed yet!
      const conf1 = await apiReq("POST", "/api/auth/email-change/confirm", { token: oldToken }, { envOverride: v2OnlyEnv });
      expect(conf1.status).toBe(200);
      expect(((await conf1.json()) as { completed: boolean }).completed).toBe(false);
      expect(
        (await env.DB.prepare("SELECT email FROM users WHERE id = ?1").bind(liamUserId).first<{ email: string }>())?.email
      ).toBe("liam@lp.test");

      // Confirm new side -> completed: true, users.email AND contacts.email updated!
      const conf2 = await apiReq("POST", "/api/auth/email-change/confirm", { token: newToken }, { envOverride: v2OnlyEnv });
      expect(conf2.status).toBe(200);
      expect(((await conf2.json()) as { completed: boolean }).completed).toBe(true);
      expect(
        (await env.DB.prepare("SELECT email FROM users WHERE id = ?1").bind(liamUserId).first<{ email: string }>())?.email
      ).toBe("liam.new@lp.test");
      expect(
        (await env.DB.prepare("SELECT email FROM contacts WHERE id = ?1").bind(cLiam.id).first<{ email: string }>())?.email
      ).toBe("liam.new@lp.test");

      // M4: Admin CANNOT use sponsor-assisted email change on another sponsor_admin (403)!
      expect(
        (
          await apiReq(
            "POST",
            `/api/admin/security/users/${admin2Id}/email-change`,
            { newEmail: "hijacked@evil.test", reason: "Trying to hijack another admin" },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);

      // M3 REAL CONFIRM RACE: Liam logs back in with passkey & starts a second email-change request, confirms oldToken,
      // then Admin #1 executes sponsor-assisted email change -> subsequent confirm of stale newToken MUST fail AND contacts.email stays admin-set!
      const reloginOpt = (await (
        await apiReq("POST", "/api/auth/passkeys/login/options", {}, { envOverride: v2OnlyEnv })
      ).json()) as { challengeId: string; options: { challenge: string } };
      const reloginAssertion = await buildFakePasskeyAssertion({
        keyPair: fakePk.keyPair,
        rpId: CANONICAL_HOST,
        origin: ORIGIN,
        challenge: reloginOpt.options.challenge,
        signCount: 6,
      });
      liamCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/passkeys/login/verify",
          { challengeId: reloginOpt.challengeId, credentialId: fakePk.credentialId, ...reloginAssertion },
          { envOverride: v2OnlyEnv }
        )
      );
      sentEmails.length = 0;
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/email-change/request",
            { newEmail: "stale.race@evil.test" },
            { cookie: liamCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);
      const staleOldToken = decodeURIComponent(
        /#token=([^\s"']+)/.exec(sentEmails.find((e) => e.to === "liam.new@lp.test")!.text ?? "")![1]!
      );
      const staleNewToken = decodeURIComponent(
        /#token=([^\s"']+)/.exec(sentEmails.find((e) => e.to === "stale.race@evil.test")!.text ?? "")![1]!
      );
      expect(
        (await apiReq("POST", "/api/auth/email-change/confirm", { token: staleOldToken }, { envOverride: v2OnlyEnv })).status
      ).toBe(200);

      // Audited sponsor-assisted email change for locked-out investor -> alerts old, new, AND all active sponsor_admins; revokes sessions; clears pending email_change_requests!
      sentEmails.length = 0;
      const adminChangeRes = await apiReq(
        "POST",
        `/api/admin/security/users/${liamUserId}/email-change`,
        { newEmail: "liam.recovered@lp.test", reason: "Investor lost access to old corporate mailbox; verified via phone" },
        { cookie: admin1Cookie, envOverride: v2OnlyEnv }
      );
      expect(adminChangeRes.status).toBe(200);
      expect(sentEmails.map((e) => e.to).sort()).toEqual([
        "admin1@harbor.test",
        "admin2@harbor.test",
        "liam.new@lp.test",
        "liam.recovered@lp.test",
      ]);

      // Layer 1 (M3): Admin email-change deleted pending request, so submitting staleNewToken returns 404 AND leaves contacts.email untouched!
      const staleConfirmRes = await apiReq(
        "POST",
        "/api/auth/email-change/confirm",
        { token: staleNewToken },
        { envOverride: v2OnlyEnv }
      );
      expect(staleConfirmRes.status).toBe(404);
      expect(
        (await env.DB.prepare("SELECT email FROM contacts WHERE id = ?1").bind(cLiam.id).first<{ email: string }>())?.email
      ).toBe("liam.recovered@lp.test");

      // Layer 2 (M3): Even if a stale email_change_request with mismatched old_email reaches final confirmation concurrently,
      // the atomic SQL guard MUST return 409 AND leave BOTH users.email and contacts.email unchanged!
      const raceToken = "race-new-token-01234567890123456789";
      const { sha256Hex } = await import("@server/security/totp");
      const raceNewHash = await sha256Hex(`email_change:new:${raceToken}`);
      const raceOldHash = await sha256Hex(`email_change:old:race-old-token-0123456789`);
      await env.DB.prepare(
        `INSERT INTO email_change_requests (id, user_id, old_email, new_email, old_token_hash, new_token_hash, old_confirmed_at, expires_at, created_at)
         VALUES (?1, ?2, 'liam.new@lp.test', 'race.attacker@evil.test', ?3, ?4, ?5, '2099-01-01T00:00:00.000Z', ?5)`
      )
        .bind(crypto.randomUUID(), liamUserId, raceOldHash, raceNewHash, nowIso)
        .run();
      const raceConfirmRes = await apiReq(
        "POST",
        "/api/auth/email-change/confirm",
        { token: raceToken },
        { envOverride: v2OnlyEnv }
      );
      expect(raceConfirmRes.status).toBe(409);
      expect(
        (await env.DB.prepare("SELECT email FROM users WHERE id = ?1").bind(liamUserId).first<{ email: string }>())?.email
      ).toBe("liam.recovered@lp.test");
      expect(
        (await env.DB.prepare("SELECT email FROM contacts WHERE id = ?1").bind(cLiam.id).first<{ email: string }>())?.email
      ).toBe("liam.recovered@lp.test");

      // M6: Audited sponsor-assisted passkey reset for locked-out investor (blocked on admins; alerts investor + all active sponsor_admins!)
      expect(
        (
          await apiReq(
            "POST",
            `/api/admin/security/users/${admin2Id}/reset-passkeys`,
            { reason: "Should be blocked on non-investor" },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);
      sentEmails.length = 0;
      expect(
        (
          await apiReq(
            "POST",
            `/api/admin/security/users/${liamUserId}/reset-passkeys`,
            { reason: "Investor lost phone with passkey; verified identity over video call" },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);
      expect(sentEmails.map((e) => e.to).sort()).toEqual([
        "admin1@harbor.test",
        "admin2@harbor.test",
        "liam.recovered@lp.test",
      ]);
      expect(
        (await env.DB.prepare("SELECT passkey_count FROM users WHERE id = ?1").bind(liamUserId).first<{ passkey_count: number }>())
          ?.passkey_count
      ).toBe(0);

      // Admin-recovery dual-control check: after Admin #1 recovers Liam's account, if Liam adds a bank account,
      // Admin #1 CANNOT unilaterally verify it (403 DUAL_CONTROL_VIOLATION), while Admin #2 CAN verify it!
      const liamRecLogin = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "liam.recovered@lp.test", password: "Liam-Portal-Pass-2026!", turnstileToken: "ts-rec" },
        { envOverride: v2OnlyEnv }
      );
      expect(liamRecLogin.status).toBe(200);
      let liamRecCookie = extractCookie(liamRecLogin);
      sentEmails.length = 0;
      await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, { cookie: liamRecCookie, envOverride: v2OnlyEnv });
      const recOtp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
      liamRecCookie = extractCookie(
        await apiReq("POST", "/api/auth/step-up/verify", { method: "email_otp", code: recOtp }, { cookie: liamRecCookie, envOverride: v2OnlyEnv })
      );
      const postRecBankRes = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: pLiam.id,
          bankName: "Post Recovery Bank",
          accountHolderName: "Liam Ventures LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "556677880011",
        },
        { cookie: liamRecCookie, envOverride: v2OnlyEnv }
      );
      expect(postRecBankRes.status).toBe(201);
      const postRecBank = (await postRecBankRes.json()) as {
        id: string;
        version: number;
        updatedAt: string;
        accountLast4: string;
      };
      expect(
        (
          await apiReq(
            "POST",
            `/api/bank-accounts/${postRecBank.id}/verify`,
            {
              expectedVersion: postRecBank.version,
              expectedUpdatedAt: postRecBank.updatedAt,
              expectedAccountLast4: postRecBank.accountLast4,
            },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);
      expect(
        (
          await apiReq(
            "POST",
            `/api/bank-accounts/${postRecBank.id}/verify`,
            {
              expectedVersion: postRecBank.version,
              expectedUpdatedAt: postRecBank.updatedAt,
              expectedAccountLast4: postRecBank.accountLast4,
            },
            { cookie: admin2Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);

      // Regression test (co_signer + admin recovery combined, AND multi-admin recovery non-overwrite):
      // 1. Admin #1 grants Victor `co_signer` on Liam's profile.
      // 2. Admin #2 runs sponsor-assisted email change on Victor -> appended to `user_admin_recoveries` (never overwrites).
      // 3. Victor logs in, steps up, and enters a bank account on Liam's profile.
      // 4. BOTH Admin #1 (the co_signer share grantor) AND Admin #2 (who recovered Victor's account) MUST get 403 DUAL_CONTROL_VIOLATION!
      const vicCoShare2 = await apiReq(
        "POST",
        `/api/crm/profiles/${pLiam.id}/shares`,
        { sharedWithUserId: viewerUserId, permission: "co_signer" },
        { cookie: admin1Cookie, envOverride: v2OnlyEnv }
      );
      expect(vicCoShare2.status).toBe(201);
      expect(
        (
          await apiReq(
            "POST",
            `/api/admin/security/users/${viewerUserId}/email-change`,
            { newEmail: "victor.recovered@viewer.test", reason: "Testing co_signer recovery dual-control block" },
            { cookie: admin2Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);
      const vicRecLogin = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "victor.recovered@viewer.test", password: "Victor-View-Pass-2026!", turnstileToken: "ts-vrec" },
        { envOverride: v2OnlyEnv, ip: "198.51.100.41" }
      );
      expect(vicRecLogin.status).toBe(200);
      let vicRecCookie = extractCookie(vicRecLogin);
      sentEmails.length = 0;
      await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, { cookie: vicRecCookie, envOverride: v2OnlyEnv });
      const vicRecOtp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
      vicRecCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/step-up/verify",
          { method: "email_otp", code: vicRecOtp },
          { cookie: vicRecCookie, envOverride: v2OnlyEnv }
        )
      );
      const vicRecBankRes = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: pLiam.id,
          bankName: "Recovered CoSigner Bank",
          accountHolderName: "Liam Ventures LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "778899001122",
        },
        { cookie: vicRecCookie, envOverride: v2OnlyEnv }
      );
      expect(vicRecBankRes.status).toBe(201);
      const vicRecBank = (await vicRecBankRes.json()) as {
        id: string;
        version: number;
        updatedAt: string;
        accountLast4: string;
      };
      // Admin #1 (share grantor) -> 403 DUAL_CONTROL_VIOLATION
      const vicVerifyA1 = await apiReq(
        "POST",
        `/api/bank-accounts/${vicRecBank.id}/verify`,
        {
          expectedVersion: vicRecBank.version,
          expectedUpdatedAt: vicRecBank.updatedAt,
          expectedAccountLast4: vicRecBank.accountLast4,
        },
        { cookie: admin1Cookie, envOverride: v2OnlyEnv }
      );
      expect(vicVerifyA1.status).toBe(403);
      expect(((await vicVerifyA1.json()) as { code: string }).code).toBe("DUAL_CONTROL_VIOLATION");
      // Admin #2 (recovering admin) -> ALSO 403 DUAL_CONTROL_VIOLATION!
      const vicVerifyA2 = await apiReq(
        "POST",
        `/api/bank-accounts/${vicRecBank.id}/verify`,
        {
          expectedVersion: vicRecBank.version,
          expectedUpdatedAt: vicRecBank.updatedAt,
          expectedAccountLast4: vicRecBank.accountLast4,
        },
        { cookie: admin2Cookie, envOverride: v2OnlyEnv }
      );
      expect(vicVerifyA2.status).toBe(403);
      expect(((await vicVerifyA2.json()) as { code: string }).code).toBe("DUAL_CONTROL_VIOLATION");

      // Multi-admin recovery non-overwrite: Admin #2 resets Liam's passkeys AFTER Admin #1 changed Liam's email ->
      // BOTH Admin #1 AND Admin #2 remain in `user_admin_recoveries` and BOTH are blocked on Liam's next bank entry!
      expect(
        (
          await apiReq(
            "POST",
            `/api/admin/security/users/${liamUserId}/reset-passkeys`,
            { reason: "Second admin passkey reset must not clear first admin recovery record" },
            { cookie: admin2Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);
      const liamRec2Login = await apiReq(
        "POST",
        "/api/auth/login",
        { email: "liam.recovered@lp.test", password: "Liam-Portal-Pass-2026!", turnstileToken: "ts-rec2" },
        { envOverride: v2OnlyEnv, ip: "198.51.100.42" }
      );
      let liamRec2Cookie = extractCookie(liamRec2Login);
      sentEmails.length = 0;
      await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, { cookie: liamRec2Cookie, envOverride: v2OnlyEnv });
      const rec2Otp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
      liamRec2Cookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/step-up/verify",
          { method: "email_otp", code: rec2Otp },
          { cookie: liamRec2Cookie, envOverride: v2OnlyEnv }
        )
      );
      const multiRecBank = (await (
        await apiReq(
          "POST",
          "/api/bank-accounts",
          {
            profileId: pLiam.id,
            bankName: "Multi Recovery Bank",
            accountHolderName: "Liam Ventures LLC",
            accountType: "checking",
            routingNumber: "021000021",
            accountNumber: "665544332211",
          },
          { cookie: liamRec2Cookie, envOverride: v2OnlyEnv }
        )
      ).json()) as { id: string; version: number; updatedAt: string; accountLast4: string };
      expect(
        (
          await apiReq(
            "POST",
            `/api/bank-accounts/${multiRecBank.id}/verify`,
            {
              expectedVersion: multiRecBank.version,
              expectedUpdatedAt: multiRecBank.updatedAt,
              expectedAccountLast4: multiRecBank.accountLast4,
            },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);
      expect(
        (
          await apiReq(
            "POST",
            `/api/bank-accounts/${multiRecBank.id}/verify`,
            {
              expectedVersion: multiRecBank.version,
              expectedUpdatedAt: multiRecBank.updatedAt,
              expectedAccountLast4: multiRecBank.accountLast4,
            },
            { cookie: admin2Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(403);

      // 6. Optional Inbound Reply Subdomain Email (`email()` handler)
      const makeInboundMsg = (opts: {
        from: string;
        headerFrom?: string;
        to: string;
        subject: string;
        body?: string;
        rawBodyOverride?: string;
        msgId: string;
        authResults?: string | string[] | null;
      }) => {
        let rejected: string | null = null;
        const headerFrom = opts.headerFrom ?? opts.from;
        const fromDomain = headerFrom.split("@")[1] ?? "lp.test";
        const rawText =
          opts.rawBodyOverride ??
          `From: ${headerFrom}\r\nTo: ${opts.to}\r\nSubject: ${opts.subject}\r\nMessage-ID: ${opts.msgId}\r\nContent-Type: text/plain\r\n\r\n${opts.body ?? ""}`;
        const raw = new ReadableStream<Uint8Array>({
          start(ctrl) {
            ctrl.enqueue(new TextEncoder().encode(rawText));
            ctrl.close();
          },
        });
        const headers = new Headers({
          from: headerFrom,
          subject: opts.subject,
          "message-id": opts.msgId,
        });
        if (opts.authResults !== null) {
          if (Array.isArray(opts.authResults)) {
            for (const ar of opts.authResults) headers.append("authentication-results", ar);
          } else {
            headers.set(
              "authentication-results",
              opts.authResults ??
                `mx.cloudflare.net; dmarc=pass header.from=${fromDomain}; spf=pass smtp.mailfrom=${opts.from}; dkim=pass header.d=${fromDomain}`
            );
          }
        }
        const msg = {
          from: opts.from,
          to: opts.to,
          headers,
          raw,
          rawSize: rawText.length,
          setReject: (reason: string) => {
            rejected = reason;
          },
          forward: async () => {},
          reply: async () => {},
        } as unknown as ForwardableEmailMessage;
        return { msg, getRejected: () => rejected };
      };

      // Disabled by default -> rejects!
      const mDisabled = makeInboundMsg({
        from: "liam.recovered@lp.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Re: Q3 Update",
        body: "Thanks for the update!",
        msgId: "<msg-1@lp.test>",
      });
      await worker.email(mDisabled.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mDisabled.getRejected()).toContain("not enabled");

      // Setting inboundReplyDomain equal to outbound sender domain MUST be rejected (400, MX conflict 2008)!
      expect(
        (
          await apiReq(
            "PATCH",
            "/api/admin/security/settings",
            { inboundReplyDomain: "updates.portal.creinvestor.app" },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(400);

      // Configure distinct reply subdomain (`reply.portal.creinvestor.app`)
      expect(
        (
          await apiReq(
            "PATCH",
            "/api/admin/security/settings",
            { inboundReplyDomain: "reply.portal.creinvestor.app" },
            { cookie: admin1Cookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);

      // M5: Missing Authentication-Results -> rejected!
      const mNoAuth = makeInboundMsg({
        from: "liam.recovered@lp.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Missing auth header",
        body: "No auth",
        msgId: "<no-auth@evil.test>",
        authResults: null,
      });
      await worker.email(mNoAuth.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mNoAuth.getRejected()).toContain("Missing Authentication-Results");

      // M5: Forged second Authentication-Results header appended after Cloudflare's fail -> rejected!
      const mForged = makeInboundMsg({
        from: "liam.recovered@lp.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Forged auth header",
        body: "Please wire to attacker bank",
        msgId: "<forged-1@evil.test>",
        authResults: [
          "mx.cloudflare.net; spf=fail smtp.mailfrom=evil.test; dmarc=none",
          "forged.example; dmarc=pass header.from=lp.test",
        ],
      });
      await worker.email(mForged.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mForged.getRejected()).toContain("authentication");

      // M5: Envelope spoofing (`From: attacker@evil.test` passing DMARC on evil.test while envelope claims liam.recovered@lp.test) -> rejected as UNKNOWN_SENDER, Liam untouched!
      const mEnvSpoof = makeInboundMsg({
        from: "liam.recovered@lp.test",
        headerFrom: "attacker@evil.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Spoofed envelope",
        body: "Change my wire details",
        msgId: "<env-spoof@evil.test>",
        authResults: "mx.cloudflare.net; dmarc=pass header.from=evil.test; spf=fail",
      });
      await worker.email(mEnvSpoof.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mEnvSpoof.getRejected()).toContain("not a registered contact");

      // Unknown sender -> rejected, zero CRM rows created!
      const mUnknown = makeInboundMsg({
        from: "stranger@unknown.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Spam",
        body: "Buy now",
        msgId: "<spam-1@unknown.test>",
      });
      await worker.email(mUnknown.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mUnknown.getRejected()).toContain("not a registered contact");

      // Valid investor reply (multipart + quoted-printable) -> decoded, logged into CRM activities, AND deduplicated on duplicate Message-ID!
      const multipartRaw = [
        "From: liam.recovered@lp.test",
        "To: ir@reply.portal.creinvestor.app",
        "Subject: Re: Q3 Update",
        "Message-ID: <valid-1@lp.test>",
        'Content-Type: multipart/alternative; boundary="bnd1"',
        "",
        "--bnd1",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        "Looking forward to the Q4 call =3D confirmed!",
        "--bnd1--",
      ].join("\r\n");
      const mValid1 = makeInboundMsg({
        from: "liam.recovered@lp.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Re: Q3 Update",
        rawBodyOverride: multipartRaw,
        msgId: "<valid-1@lp.test>",
      });
      await worker.email(mValid1.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mValid1.getRejected()).toBeNull();

      const mValidDup = makeInboundMsg({
        from: "liam.recovered@lp.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Re: Q3 Update",
        rawBodyOverride: multipartRaw,
        msgId: "<valid-1@lp.test>",
      });
      await worker.email(mValidDup.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);

      // Valid SPF+DKIM pass (without DMARC pass) -> also accepted!
      const mSpfDkim = makeInboundMsg({
        from: "liam.recovered@lp.test",
        to: "ir@reply.portal.creinvestor.app",
        subject: "Re: K-1 Question",
        body: "Thanks for sending the K-1.",
        msgId: "<valid-2@lp.test>",
        authResults:
          "mx.cloudflare.net; spf=pass smtp.mailfrom=liam.recovered@lp.test; dkim=pass header.d=lp.test; dmarc=none",
      });
      await worker.email(mSpfDkim.msg, { ...env, ...v2OnlyEnv } as typeof env, {} as ExecutionContext);
      expect(mSpfDkim.getRejected()).toBeNull();

      const { results: inboundActs } = await env.DB.prepare(
        "SELECT subject, body FROM activities WHERE contact_id = ?1 AND activity_type = 'email_inbound' ORDER BY created_at ASC"
      )
        .bind(cLiam.id)
        .all<{ subject: string; body: string }>();
      expect(inboundActs).toHaveLength(2);
      expect(inboundActs[0]!.body).toContain("Looking forward to the Q4 call = confirmed!");
      expect(inboundActs[1]!.body).toContain("Thanks for sending the K-1.");
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
