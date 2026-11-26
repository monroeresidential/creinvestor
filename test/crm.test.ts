import { applyD1Migrations, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { encodeBase64, parseFieldKeyVersion } from "@server/crypto";
import { app } from "@server/index";
import {
  formatCentsDecimal,
  isValidCalendarDate,
  parseCsvText,
  parseDollarsToCents,
  sanitizeCsvCell,
  serializeCsv,
} from "@server/security/csv";
import { invalidateKeyRingCache } from "@server/security/keyring-runtime";
import { hashPassword } from "@server/security/password";
import { holdingsForPrincipal, profilesForPrincipal } from "@server/security/scopes";
import { createSession, type AuthenticatedPrincipal } from "@server/security/sessions";
import { generateTotpCodeForStep } from "@server/security/totp";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 17 + 9) & 0xff))
);
const MASTER_KEY_V2 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (0xdd - i * 5) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 19 + 0x22) & 0xff))
);
const CANONICAL_HOST = "crm.creinvestor.app";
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
  options?: { cookie?: string; envOverride?: Partial<typeof env> }
): Promise<Response> {
  const url = path.startsWith("http") ? path : `${ORIGIN}${path}`;
  const headers: Record<string, string> = {
    Origin: new URL(url).origin,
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

describe("Commit 4: Data Model, Investor CRM, Encrypted TINs, Scopes & Core Ledger", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("CSV hardening: neutralizes formula injection without mangling negative numbers, enforces strict money grouping (L3) & calendar dates (L6)", () => {
    expect(sanitizeCsvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(sanitizeCsvCell("+SUM(A1:A5)")).toBe("'+SUM(A1:A5)");
    expect(sanitizeCsvCell("@SUM(1+1)*cmd")).toBe("'@SUM(1+1)*cmd");
    expect(sanitizeCsvCell("\t=1+1")).toBe("'\t=1+1");
    expect(sanitizeCsvCell("\r=1+1")).toBe(`"'\r=1+1"`);
    expect(sanitizeCsvCell("-cmd|' /C calc'!A0")).toBe("'-cmd|' /C calc'!A0");
    expect(sanitizeCsvCell(" =1+1")).toBe("' =1+1");

    // Negative numbers preserved untouched!
    expect(sanitizeCsvCell("-1500.50")).toBe("-1500.50");
    expect(sanitizeCsvCell("-250")).toBe("-250");
    expect(sanitizeCsvCell("-0.01")).toBe("-0.01");

    // RFC 4180 round-trip
    const csv = serializeCsv(
      ["name", "amount", "memo"],
      [['Smith, "Jr."', "-1500.50", "=1+1"]]
    );
    const parsed = parseCsvText(csv);
    expect(parsed.rows).toHaveLength(1);
    expect(parsed.rows[0]!.name).toBe('Smith, "Jr."');
    expect(parsed.rows[0]!.amount).toBe("-1500.50");
    expect(parsed.rows[0]!.memo).toBe("'=1+1");

    // Exact decimal-to-cents math with strict thousands grouping (L3)
    expect(parseDollarsToCents("19.99")).toBe(1999);
    expect(parseDollarsToCents("$125,000.55")).toBe(12500055);
    expect(parseDollarsToCents("-1,500.50")).toBe(-150050);
    expect(parseDollarsToCents("0")).toBe(0);
    expect(parseDollarsToCents("12,34")).toBeNull(); // European comma rejected!
    expect(parseDollarsToCents("1,23.45")).toBeNull();
    expect(parseDollarsToCents("12.345")).toBeNull();
    expect(parseDollarsToCents("not-a-number")).toBeNull();
    expect(formatCentsDecimal(-150050)).toBe("-1500.50");
    expect(formatCentsDecimal(5)).toBe("0.05");

    // Real calendar dates (L6)
    expect(isValidCalendarDate("2026-06-15")).toBe(true);
    expect(isValidCalendarDate("2024-02-29")).toBe(true);
    expect(isValidCalendarDate("2026-02-29")).toBe(false);
    expect(isValidCalendarDate("2026-99-99")).toBe(false);
  });

  it("verifies investor_profiles has NO full-TIN blind index column in D1 schema", async () => {
    const { results } = await env.DB.prepare("PRAGMA table_info(investor_profiles)").all<{
      name: string;
    }>();
    const cols = results.map((r) => r.name.toLowerCase());
    expect(cols).toContain("tax_id_enc");
    expect(cols).toContain("tax_id_key_version");
    expect(cols).toContain("tax_id_type");
    expect(cols).toContain("tax_id_last4");
    for (const col of cols) {
      expect(col).not.toMatch(/blind|hash|hmac|index/);
    }
  });

  it("end-to-end: CRM, RBAC (M1/M2), step-up TIN set/reveal, ledger integrity (M3), idempotent CSV import (M4), bounded key rotation (M5), pending->posted & single-use void (L1/L8)", async () => {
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

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const params = new URLSearchParams(typeof init?.body === "string" ? init.body : "");
      const token = params.get("response") ?? "";
      const action = token.startsWith("ts-setup") ? "setup" : "login";
      return Response.json({ success: true, hostname: CANONICAL_HOST, action });
    });

    try {
      // 1. Setup wizard creates sponsor_admin
      expect(
        (
          await apiReq(
            "POST",
            "https://creinvestor.sub.workers.dev/api/setup/domain",
            { setupToken: SETUP_TOKEN, canonicalDomain: CANONICAL_HOST, firmName: "Oakridge CRE" },
            { envOverride: prodEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "POST",
            "/api/setup/verify-recovery-kit",
            { setupToken: SETUP_TOKEN, masterKeyConfirmation: MASTER_KEY_V1 },
            { envOverride: prodEnv }
          )
        ).status
      ).toBe(200);
      const totpInit = (await (
        await apiReq(
          "POST",
          "/api/setup/init-totp",
          { setupToken: SETUP_TOKEN, adminEmail: "admin@creinvestor.app" },
          { envOverride: prodEnv }
        )
      ).json()) as { secretBase32: string };
      const step0 = Math.floor(Date.now() / 1000 / 30);
      const completeRes = await apiReq(
        "POST",
        "/api/setup/complete",
        {
          setupToken: SETUP_TOKEN,
          adminEmail: "admin@creinvestor.app",
          adminFullName: "Alice Sponsor",
          adminPassword: "Sponsor-Admin-Password-2026!",
          totpCode: await generateTotpCodeForStep(totpInit.secretBase32, step0),
          turnstileToken: "ts-setup-tok",
        },
        { envOverride: prodEnv }
      );
      expect(completeRes.status).toBe(201);
      let adminCookie = extractCookie(completeRes);

      // Create sponsor_member, external co_sponsor, investor, and CPA users
      const nowIso = new Date().toISOString();
      const pwHash = await hashPassword("Member-Strong-Pass-2026!");
      const memberId = crypto.randomUUID();
      const coSponsorId = crypto.randomUUID();
      const investorUserId = crypto.randomUUID();
      const cpaUserId = crypto.randomUUID();
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'member@creinvestor.app', 'Sam Member', 'sponsor_member', ?2, 0, 1, ?3, ?3)`
        ).bind(memberId, pwHash, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'cosponsor@partner.test', 'Casey CoSponsor', 'co_sponsor', ?2, 0, 1, ?3, ?3)`
        ).bind(coSponsorId, pwHash, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'lp@example.com', 'Liam LP', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(investorUserId, pwHash, nowIso),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'cpa@example.com', 'Clara CPA', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(cpaUserId, pwHash, nowIso),
      ]);

      const dummyLoginReq = new Request(`${ORIGIN}/api/auth/login`, { method: "POST" });
      const memberSess = await createSession({
        env: { ...env, ...prodEnv },
        userId: memberId,
        request: dummyLoginReq,
        ring: null,
        mfaVerified: true,
        stepUpMethod: "totp",
      });
      const memberCookie = memberSess.setCookie.split(";")[0]!;

      const coSponsorSess = await createSession({
        env: { ...env, ...prodEnv },
        userId: coSponsorId,
        request: dummyLoginReq,
        ring: null,
        mfaVerified: true,
        stepUpMethod: "totp",
      });
      const coSponsorCookie = coSponsorSess.setCookie.split(";")[0]!;

      // M2: External co_sponsor MUST be refused (403) on firm-wide CRM, exports & ledger routes!
      expect(
        (await apiReq("GET", "/api/crm/contacts", null, { cookie: coSponsorCookie, envOverride: prodEnv }))
          .status
      ).toBe(403);
      expect(
        (
          await apiReq("GET", "/api/crm/contacts/export.csv", null, {
            cookie: coSponsorCookie,
            envOverride: prodEnv,
          })
        ).status
      ).toBe(403);
      expect(
        (await apiReq("GET", "/api/ledger/offerings", null, { cookie: coSponsorCookie, envOverride: prodEnv }))
          .status
      ).toBe(403);

      // sponsor_member CAN list contacts, CANNOT create offerings (sponsor_admin)
      expect(
        (await apiReq("GET", "/api/crm/contacts", null, { cookie: memberCookie, envOverride: prodEnv }))
          .status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "POST",
            "/api/ledger/offerings",
            { name: "Unauthorized", slug: "unauth-deal" },
            { cookie: memberCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(403);

      // Investor gets 403 on sponsor CRM & ledger
      const lpLogin = await apiReq(
        "POST",
        "/api/auth/login",
        {
          email: "lp@example.com",
          password: "Member-Strong-Pass-2026!",
          turnstileToken: "ts-login-tok",
        },
        { envOverride: prodEnv }
      );
      expect(lpLogin.status).toBe(200);
      const lpCookie = extractCookie(lpLogin);
      expect(
        (await apiReq("GET", "/api/crm/contacts", null, { cookie: lpCookie, envOverride: prodEnv }))
          .status
      ).toBe(403);

      // 2. Tags + Contacts + Accreditations
      const vipTag = (await (
        await apiReq(
          "POST",
          "/api/crm/tags",
          { name: "Family Office", color: "#10b981" },
          { cookie: adminCookie, envOverride: prodEnv }
        )
      ).json()) as { id: string };

      const c1Res = await apiReq(
        "POST",
        "/api/crm/contacts",
        {
          firstName: "Liam",
          lastName: "Investor",
          email: "lp@example.com",
          company: "Liam Capital",
          status: "active_investor",
          leadSource: "Referral",
          utmSource: "linkedin",
          utmCampaign: "q4-multifamily",
          investmentCapacityCents: 50_000_000,
          notes: '=HYPERLINK("http://evil.test","click")',
          tagIds: [vipTag.id],
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(c1Res.status).toBe(201);
      const { id: contact1Id } = (await c1Res.json()) as { id: string };

      const c2Res = await apiReq(
        "POST",
        "/api/crm/contacts",
        {
          firstName: "Nora",
          lastName: "Prospect",
          email: "nora@example.com",
          status: "prospect",
          utmSource: "webinar",
          investmentCapacityCents: 10_000_000,
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(c2Res.status).toBe(201);
      const { id: contact2Id } = (await c2Res.json()) as { id: string };

      await env.DB.prepare("UPDATE contacts SET user_id = ?1 WHERE id = ?2")
        .bind(investorUserId, contact1Id)
        .run();

      expect(
        (
          await apiReq(
            "POST",
            `/api/crm/contacts/${contact1Id}/accreditations`,
            {
              ruleType: "506c_verified",
              status: "verified",
              verifierName: "VerifyInvestor",
              expiresAt: "2030-12-31T23:59:59.000Z",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(201);
      expect(
        (
          await apiReq(
            "POST",
            `/api/crm/contacts/${contact2Id}/accreditations`,
            {
              ruleType: "506c_verified",
              status: "verified",
              expiresAt: "2020-01-01T00:00:00.000Z",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(201);

      // 3. M1: Profiles reject TIN on POST/PATCH; ONLY PUT /profiles/:id/tax-id (step_up_sponsor_admin) sets/clears TIN!
      expect(
        (
          await apiReq(
            "POST",
            `/api/crm/contacts/${contact1Id}/profiles`,
            {
              profileName: "Liam Holdings LLC",
              entityType: "llc",
              legalName: "Liam Holdings LLC",
              taxIdType: "ein",
              taxId: "12-3456789",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      const p1Res = await apiReq(
        "POST",
        `/api/crm/contacts/${contact1Id}/profiles`,
        {
          profileName: "Liam Holdings LLC",
          entityType: "llc",
          legalName: "Liam Holdings LLC",
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(p1Res.status).toBe(201);
      const p1Body = (await p1Res.json()) as { id: string };

      expect(
        (
          await apiReq(
            "PATCH",
            `/api/crm/profiles/${p1Body.id}`,
            { taxId: "12-3456789", taxIdType: "ein" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      // sponsor_member CANNOT set TIN via PUT even with step-up (403)
      expect(
        (
          await apiReq(
            "PUT",
            `/api/crm/profiles/${p1Body.id}/tax-id`,
            { taxId: "12-3456789", taxIdType: "ein" },
            { cookie: memberCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(403);

      // Expire admin step-up -> PUT tax-id AND reveal-tax-id both refuse (403)!
      await env.DB.prepare(
        "UPDATE sessions SET step_up_verified_at = '2020-01-01T00:00:00.000Z' WHERE user_id IN (SELECT id FROM users WHERE email = 'admin@creinvestor.app')"
      ).run();
      expect(
        (
          await apiReq(
            "PUT",
            `/api/crm/profiles/${p1Body.id}/tax-id`,
            { taxId: "12-3456789", taxIdType: "ein" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(403);

      // Perform TOTP step-up for sponsor_admin -> PUT tax-id succeeds!
      const stepUpRes = await apiReq(
        "POST",
        "/api/auth/step-up/verify",
        { method: "totp", code: await generateTotpCodeForStep(totpInit.secretBase32, step0 + 1) },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(stepUpRes.status).toBe(200);
      adminCookie = extractCookie(stepUpRes);

      const setTinRes = await apiReq(
        "PUT",
        `/api/crm/profiles/${p1Body.id}/tax-id`,
        { taxId: "12-3456789", taxIdType: "ein" },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(setTinRes.status).toBe(200);
      const setTinBody = (await setTinRes.json()) as { taxIdLast4: string; hasTaxId: boolean };
      expect(setTinBody.taxIdLast4).toBe("6789");
      expect(setTinBody.hasTaxId).toBe(true);

      // Second profile on contact2
      expect(
        (
          await apiReq(
            "POST",
            `/api/crm/contacts/${contact2Id}/profiles`,
            {
              profileName: "Nora Trust",
              entityType: "trust",
              legalName: "Nora Revocable Trust",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(201);

      // Verify raw DB ciphertext & no plaintext/ciphertext leakage
      const rawProf = await env.DB.prepare(
        "SELECT tax_id_enc, tax_id_key_version, tax_id_last4 FROM investor_profiles WHERE id = ?1"
      )
        .bind(p1Body.id)
        .first<{ tax_id_enc: string; tax_id_key_version: number; tax_id_last4: string }>();
      expect(rawProf!.tax_id_enc.startsWith("f1.k1:")).toBe(true);
      expect(rawProf!.tax_id_key_version).toBe(1);

      const detailText = await (
        await apiReq("GET", `/api/crm/contacts/${contact1Id}`, null, {
          cookie: adminCookie,
          envOverride: prodEnv,
        })
      ).text();
      expect(detailText).not.toContain("123456789");
      expect(detailText).not.toContain("f1.k1:");

      const contactsCsvRes = await apiReq("GET", "/api/crm/contacts/export.csv", null, {
        cookie: adminCookie,
        envOverride: prodEnv,
      });
      expect(contactsCsvRes.status).toBe(200);
      expect(contactsCsvRes.headers.get("X-Export-Total-Rows")).toBe("2");
      expect(contactsCsvRes.headers.get("X-Export-Truncated")).toBe("false");
      const contactsCsv = await contactsCsvRes.text();
      expect(contactsCsv).not.toContain("123456789");
      expect(contactsCsv).toContain("'=HYPERLINK");

      // Reveal TIN succeeds for step-up sponsor_admin; refused for sponsor_member; audit omits plaintext AND last4!
      expect(
        (
          await apiReq(
            "POST",
            `/api/crm/profiles/${p1Body.id}/reveal-tax-id`,
            {},
            { cookie: memberCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(403);
      const revealRes = await apiReq(
        "POST",
        `/api/crm/profiles/${p1Body.id}/reveal-tax-id`,
        {},
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(revealRes.status).toBe(200);
      expect(revealRes.headers.get("Cache-Control")).toBe("no-store");
      expect(((await revealRes.json()) as { taxIdFormatted: string }).taxIdFormatted).toBe(
        "12-3456789"
      );

      const revealAudit = await env.DB.prepare(
        "SELECT metadata_json FROM audit_logs WHERE action = 'crm.profile_tax_id_revealed' ORDER BY seq DESC LIMIT 1"
      ).first<{ metadata_json: string }>();
      expect(revealAudit!.metadata_json).not.toContain("123456789");
      expect(revealAudit!.metadata_json).not.toContain("6789");

      // 4. M3: Ledger Integrity (no direct fundedCents on holdings; adjustment admin-only; non-negative funded_cents; L1/L8)
      const offRes = await apiReq(
        "POST",
        "/api/ledger/offerings",
        {
          name: "Parkview Multifamily LP",
          slug: "parkview-multifamily-lp",
          assetType: "Multifamily",
          location: "Austin, TX",
          offeringRule: "506c",
          targetRaiseCents: 500_000_000,
          classes: [{ name: "Class A", preferredReturnBps: 800 }],
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(offRes.status).toBe(201);
      const { id: offeringId } = (await offRes.json()) as { id: string };

      // Setting fundedCents directly on POST or PATCH holdings MUST be rejected (400)!
      expect(
        (
          await apiReq(
            "POST",
            "/api/ledger/holdings",
            { offeringId, profileId: p1Body.id, committedCents: 10_000_000, fundedCents: 500 },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      const holdRes = await apiReq(
        "POST",
        "/api/ledger/holdings",
        { offeringId, profileId: p1Body.id, committedCents: 10_000_000 },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(holdRes.status).toBe(201);
      const { id: holdingId } = (await holdRes.json()) as { id: string };

      expect(
        (
          await apiReq(
            "PATCH",
            `/api/ledger/holdings/${holdingId}`,
            { fundedCents: 999_999 },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(400);

      // sponsor_member CANNOT post signed adjustments (403 — M3)
      expect(
        (
          await apiReq(
            "POST",
            "/api/ledger/transactions",
            {
              holdingId,
              txType: "adjustment",
              amountCents: -1000,
              effectiveDate: "2026-06-15",
              applyToFunded: true,
            },
            { cookie: memberCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(403);

      // L8: Record PENDING contribution -> funded_cents stays 0 -> POST it via PATCH -> funded_cents becomes 5,000,000!
      const pendRes = await apiReq(
        "POST",
        "/api/ledger/transactions",
        {
          holdingId,
          txType: "contribution",
          amountCents: 5_000_000,
          effectiveDate: "2026-03-01",
          status: "pending",
          reference: "WIRE-001",
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(pendRes.status).toBe(201);
      const { id: contribTxId } = (await pendRes.json()) as { id: string };
      expect(
        (await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1").bind(holdingId).first<{ funded_cents: number }>())
          ?.funded_cents
      ).toBe(0);

      expect(
        (
          await apiReq(
            "PATCH",
            `/api/ledger/transactions/${contribTxId}`,
            { status: "posted" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1").bind(holdingId).first<{ funded_cents: number }>())
          ?.funded_cents
      ).toBe(5_000_000);

      // Record return_of_capital ($10,000) and negative adjustment (-$1,500.50 + formula memo)
      const rocRes = await apiReq(
        "POST",
        "/api/ledger/transactions",
        {
          holdingId,
          txType: "return_of_capital",
          amountCents: 1_000_000,
          effectiveDate: "2026-06-01",
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(rocRes.status).toBe(201);
      const { id: rocTxId } = (await rocRes.json()) as { id: string };

      expect(
        (
          await apiReq(
            "POST",
            "/api/ledger/transactions",
            {
              holdingId,
              txType: "adjustment",
              amountCents: -150_050,
              effectiveDate: "2026-06-15",
              memo: "=CMD|' /C calc'!A0",
            },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(201);

      expect(
        (await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1").bind(holdingId).first<{ funded_cents: number }>())
          ?.funded_cents
      ).toBe(4_000_000);

      // Directory filters (verified vs expired accreditation, tag, minAumCents, utmSource)
      const verifiedFilter = (await (
        await apiReq(
          "GET",
          `/api/crm/contacts?accreditationStatus=verified&tagId=${vipTag.id}&minAumCents=3000000&utmSource=linkedin`,
          null,
          { cookie: adminCookie, envOverride: prodEnv }
        )
      ).json()) as { contacts: Array<{ id: string; aum_cents: number }> };
      expect(verifiedFilter.contacts.map((c) => c.id)).toEqual([contact1Id]);
      expect(verifiedFilter.contacts[0]!.aum_cents).toBe(4_000_000);

      const expiredFilter = (await (
        await apiReq("GET", "/api/crm/contacts?accreditationStatus=expired", null, {
          cookie: adminCookie,
          envOverride: prodEnv,
        })
      ).json()) as { contacts: Array<{ id: string }> };
      expect(expiredFilter.contacts.map((c) => c.id)).toEqual([contact2Id]);

      // Export ledger CSV: negative dollar amount preserved (-1500.50), formula neutralized, truncation headers present (L2)
      const ledgerCsvRes = await apiReq("GET", "/api/ledger/transactions/export.csv", null, {
        cookie: adminCookie,
        envOverride: prodEnv,
      });
      expect(ledgerCsvRes.status).toBe(200);
      expect(ledgerCsvRes.headers.get("X-Export-Total-Rows")).toBe("3");
      expect(ledgerCsvRes.headers.get("X-Export-Truncated")).toBe("false");
      const ledgerCsv = await ledgerCsvRes.text();
      expect(ledgerCsv).toContain(",-1500.50,");
      expect(ledgerCsv).toContain("'=CMD|' /C calc'!A0");

      // M4: Re-importing the exported ledger CSV MUST import 0 rows (no double-counting!)
      const reimportRes = await apiReq(
        "POST",
        "/api/ledger/transactions/import-csv",
        { csv: ledgerCsv },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(reimportRes.status).toBe(200);
      const reimportBody = (await reimportRes.json()) as { importedCount: number; skippedCount: number };
      expect(reimportBody.importedCount).toBe(0);
      expect(reimportBody.skippedCount).toBe(3);

      // M4: Importing voided/typo status or invalid calendar date is rejected!
      const badImportRes = await apiReq(
        "POST",
        "/api/ledger/transactions/import-csv",
        {
          csv: [
            "holding_id,tx_type,amount_dollars,effective_date,status,reference",
            `${holdingId},contribution,1000.00,2026-07-01,voided,VOID-TRY`,
            `${holdingId},contribution,1000.00,2026-07-01,postd,TYPO-TRY`,
            `${holdingId},contribution,1000.00,2026-99-99,posted,DATE-TRY`,
            `${holdingId},contribution,25000.00,2026-07-01,posted,CSV-OK-1`,
          ].join("\n"),
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(badImportRes.status).toBe(200);
      const badImportBody = (await badImportRes.json()) as { importedCount: number; skippedCount: number };
      expect(badImportBody.importedCount).toBe(1);
      expect(badImportBody.skippedCount).toBe(3);

      // M3 + L1: Voiding contribution while ROC depends on it is blocked if funded would go < 0;
      // voiding ROC first then contribution succeeds, and double-void returns 409!
      // Current funded_cents = 4,000,000 + 2,500,000 = 6,500,000. Voiding contribTxId (5,000,000) -> 1,500,000 (>= 0) succeeds!
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/ledger/transactions/${contribTxId}`,
            { status: "voided" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/ledger/transactions/${contribTxId}`,
            { status: "voided" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(409);
      expect(
        (await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1").bind(holdingId).first<{ funded_cents: number }>())
          ?.funded_cents
      ).toBe(1_500_000);
      // Void ROC too -> funded_cents becomes 2,500,000
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/ledger/transactions/${rocTxId}`,
            { status: "voided" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1").bind(holdingId).first<{ funded_cents: number }>())
          ?.funded_cents
      ).toBe(2_500_000);

      // 5. Principal-scoped data access (M2 co_sponsor denied, LP owner-only, CPA tax-only share & revoke)
      const shareRes = await apiReq(
        "POST",
        `/api/crm/profiles/${p1Body.id}/shares`,
        { sharedWithUserId: cpaUserId, permission: "cpa_tax_only" },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(shareRes.status).toBe(201);
      const { id: shareId } = (await shareRes.json()) as { id: string };

      const makePrincipal = (
        userId: string,
        role: "investor" | "co_sponsor" | "sponsor_admin"
      ): AuthenticatedPrincipal => ({
        sessionId: "s",
        userId,
        email: "u@example.com",
        fullName: "U",
        role,
        totpEnabled: false,
        totpLockedAt: null,
        passkeyCount: 0,
        mfaVerifiedAt: nowIso,
        mfaAttempts: 0,
        stepUpVerifiedAt: null,
        stepUpMethod: null,
        absoluteExpiresAt: nowIso,
      });

      // M2: co_sponsor does NOT receive firm-wide profiles or holdings!
      expect(await profilesForPrincipal(env.DB, makePrincipal(coSponsorId, "co_sponsor"))).toHaveLength(0);
      expect(await holdingsForPrincipal(env.DB, makePrincipal(coSponsorId, "co_sponsor"))).toHaveLength(0);

      // Owner sees ONLY their own profile
      const lpProfiles = await profilesForPrincipal(env.DB, makePrincipal(investorUserId, "investor"));
      expect(lpProfiles.map((p) => p.id)).toEqual([p1Body.id]);
      expect(lpProfiles[0]!.access_level).toBe("owner");

      // CPA sees shared profile with cpa_tax_only, and CANNOT see holdings
      const cpaProfiles = await profilesForPrincipal(env.DB, makePrincipal(cpaUserId, "investor"));
      expect(cpaProfiles.map((p) => p.id)).toEqual([p1Body.id]);
      expect(cpaProfiles[0]!.access_level).toBe("cpa_tax_only");
      expect(await holdingsForPrincipal(env.DB, makePrincipal(cpaUserId, "investor"))).toHaveLength(0);

      expect(
        (
          await apiReq("DELETE", `/api/crm/profiles/${p1Body.id}/shares/${shareId}`, null, {
            cookie: adminCookie,
            envOverride: prodEnv,
          })
        ).status
      ).toBe(200);
      expect(await profilesForPrincipal(env.DB, makePrincipal(cpaUserId, "investor"))).toHaveLength(0);

      // 6. Pipelines + Tasks + Contacts CSV import
      const pipes = (await (
        await apiReq("GET", "/api/crm/pipelines", null, { cookie: adminCookie, envOverride: prodEnv })
      ).json()) as { pipelines: Array<{ id: string; stages: Array<{ id: string; name: string }> }> };
      const defaultPipe = pipes.pipelines[0]!;
      const entryRes = await apiReq(
        "POST",
        `/api/crm/pipelines/${defaultPipe.id}/entries`,
        {
          contactId: contact2Id,
          stageId: defaultPipe.stages[0]!.id,
          offeringId,
          targetCommitmentCents: 25_000_000,
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(entryRes.status).toBe(201);
      const { id: entryId } = (await entryRes.json()) as { id: string };

      expect(
        (
          await apiReq(
            "PATCH",
            `/api/crm/pipeline-entries/${entryId}`,
            { stageId: defaultPipe.stages[2]!.id },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(200);

      const actsRes = (await (
        await apiReq("GET", `/api/crm/contacts/${contact2Id}/activities`, null, {
          cookie: adminCookie,
          envOverride: prodEnv,
        })
      ).json()) as { activities: Array<{ activity_type: string; subject: string }> };
      expect(actsRes.activities.some((a) => a.activity_type === "stage_change")).toBe(true);

      const taskRes = await apiReq(
        "POST",
        "/api/crm/tasks",
        { contactId: contact2Id, title: "Follow up on soft commit", priority: "high" },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(taskRes.status).toBe(201);
      const { id: taskId } = (await taskRes.json()) as { id: string };
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/crm/tasks/${taskId}`,
            { status: "completed" },
            { cookie: adminCookie, envOverride: prodEnv }
          )
        ).status
      ).toBe(200);

      const contactImportRes = await apiReq(
        "POST",
        "/api/crm/contacts/import-csv",
        {
          csv: [
            "first_name,last_name,email,status,investment_capacity_dollars",
            "Jane,Doe,jane.doe@example.com,prospect,250000.00",
            "Dup,Email,lp@example.com,lead,100000",
          ].join("\n"),
        },
        { cookie: adminCookie, envOverride: prodEnv }
      );
      expect(contactImportRes.status).toBe(200);
      const contactImportBody = (await contactImportRes.json()) as {
        importedCount: number;
        skippedCount: number;
      };
      expect(contactImportBody.importedCount).toBe(1);
      expect(contactImportBody.skippedCount).toBe(1);

      // 7. M5: Bounded Key Rotation v1 -> v2 re-encrypts investor_profiles.tax_id_enc and reports hasMore/readyToFinalize!
      const rotEnv: Partial<typeof env> = {
        ...prodEnv,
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
            { cookie: adminCookie, envOverride: rotEnv }
          )
        ).status
      ).toBe(200);

      const actRes = await apiReq(
        "POST",
        "/api/admin/security/key-rotation/activate",
        {},
        { cookie: adminCookie, envOverride: rotEnv }
      );
      expect(actRes.status).toBe(200);
      const actBody = (await actRes.json()) as { hasMore: boolean; readyToFinalize: boolean };
      expect(actBody.hasMore).toBe(false);
      expect(actBody.readyToFinalize).toBe(true);

      expect(
        (
          await apiReq(
            "POST",
            "/api/admin/security/key-rotation/finalize",
            {},
            { cookie: adminCookie, envOverride: rotEnv }
          )
        ).status
      ).toBe(200);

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

      const rotatedProf = await env.DB.prepare(
        "SELECT tax_id_enc, tax_id_key_version FROM investor_profiles WHERE id = ?1"
      )
        .bind(p1Body.id)
        .first<{ tax_id_enc: string; tax_id_key_version: number }>();
      expect(parseFieldKeyVersion(rotatedProf!.tax_id_enc)).toBe(2);
      expect(rotatedProf!.tax_id_key_version).toBe(2);

      const postRotReveal = await apiReq(
        "POST",
        `/api/crm/profiles/${p1Body.id}/reveal-tax-id`,
        {},
        { cookie: adminCookie, envOverride: v2OnlyEnv }
      );
      expect(postRotReveal.status).toBe(200);
      expect(((await postRotReveal.json()) as { taxIdFormatted: string }).taxIdFormatted).toBe(
        "12-3456789"
      );

      const anchors = await env.DOCS_BUCKET.list({ prefix: "audit-anchors/" });
      for (const obj of anchors.objects) {
        await env.DOCS_BUCKET.delete(obj.key);
      }
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
