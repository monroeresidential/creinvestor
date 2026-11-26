import { applyD1Migrations, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { encodeBase64 } from "@server/crypto";
import type { EmailMessageBuilder } from "@server/env";
import { app } from "@server/index";
import { invalidateKeyRingCache } from "@server/security/keyring-runtime";
import { hashPassword } from "@server/security/password";
import { generateTotpCodeForStep } from "@server/security/totp";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 23 + 17) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 53 + 11) & 0xff))
);
const CANONICAL_HOST = "deals.creinvestor.app";
const ORIGIN = `https://${CANONICAL_HOST}`;

// Minimal valid 1x1 PNG header bytes
const PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xde,
]);
const PDF_BYTES = new TextEncoder().encode("%PDF-1.4\n1 0 obj <<>> endobj\n%%EOF\n");

function extractCookie(res: Response): string {
  const setCookie = res.headers.get("Set-Cookie");
  if (!setCookie) throw new Error(`Missing Set-Cookie header (status=${res.status})`);
  return setCookie.split(";")[0]!;
}

async function apiReq(
  method: string,
  path: string,
  body: Record<string, unknown> | FormData | null,
  options?: { cookie?: string; envOverride?: Partial<typeof env>; ip?: string }
): Promise<Response> {
  const url = path.startsWith("http") ? path : `${ORIGIN}${path}`;
  const headers: Record<string, string> = {
    Origin: new URL(url).origin,
    "Sec-Fetch-Site": "same-origin",
  };
  if (options?.ip) headers["CF-Connecting-IP"] = options.ip;
  let reqBody: BodyInit | undefined;
  if (body instanceof FormData) {
    reqBody = body;
  } else if (body !== null) {
    headers["Content-Type"] = "application/json";
    reqBody = JSON.stringify(body);
  }
  if (options?.cookie) headers.Cookie = options.cookie;
  const req = new Request(url, { method, headers, body: reqBody });
  return app.fetch(req, { ...env, ...(options?.envOverride ?? {}) });
}

async function setAuditSequencerSecrets(secrets: { ENCRYPTION_MASTER_KEY?: string }): Promise<void> {
  const stub = env.AUDIT_SEQUENCER.get(env.AUDIT_SEQUENCER.idFromName("singleton"));
  await runInDurableObject(stub, (instance) => {
    const target = instance as unknown as { env: Record<string, unknown> };
    target.env.ENCRYPTION_MASTER_KEY = secrets.ENCRYPTION_MASTER_KEY;
  });
}

describe("Commit 8: Deal Rooms (506b/506c), Galleries, Custom Tabs, Soft Commitments & Offering Insights", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("end-to-end: 506b/506c isolation, encrypted gallery streaming, contact/tag access, soft commitments & waitlist, and Offering Insights", async () => {
    const sentEmails: EmailMessageBuilder[] = [];
    const testEnv: Partial<typeof env> = {
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      SETUP_TOKEN,
      TURNSTILE_SITE_KEY: "0x4AAAAAA_c8_site",
      TURNSTILE_SECRET_KEY: "0x4AAAAAA_c8_secret",
      EMAIL: {
        send: async (msg: EmailMessageBuilder) => {
          sentEmails.push(msg);
          return { messageId: `msg-${sentEmails.length}` };
        },
      },
    };
    await setAuditSequencerSecrets({ ENCRYPTION_MASTER_KEY: MASTER_KEY_V1 });
    invalidateKeyRingCache();

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const params = new URLSearchParams(typeof init?.body === "string" ? init.body : "");
      const token = params.get("response") ?? "";
      if (token === "bad-turnstile-token") {
        return Response.json({ success: false, hostname: CANONICAL_HOST, action: "deal_interest" });
      }
      if (token === "wrong-action-token") {
        return Response.json({ success: true, hostname: CANONICAL_HOST, action: "login" });
      }
      const action = token.startsWith("ts-setup")
        ? "setup"
        : token.startsWith("ts-deal")
          ? "deal_interest"
          : "login";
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
              firmName: "Summit CRE Capital",
              senderEmail: "ir@updates.deals.creinvestor.app",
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
          { setupToken: SETUP_TOKEN, adminEmail: "admin@summit.test" },
          { envOverride: testEnv }
        )
      ).json()) as { secretBase32: string };
      const completeRes = await apiReq(
        "POST",
        "/api/setup/complete",
        {
          setupToken: SETUP_TOKEN,
          adminEmail: "admin@summit.test",
          adminFullName: "Summit Admin",
          adminPassword: "Summit-Admin-Password-2026!",
          totpCode: await generateTotpCodeForStep(initTotp.secretBase32, Math.floor(Date.now() / 30_000)),
          turnstileToken: "ts-setup-ok",
        },
        { envOverride: testEnv }
      );
      expect(completeRes.status).toBe(201);
      const adminCookie = extractCookie(completeRes);

      // 2. Seed two offerings (one 506b, one 506c), two LP contacts + users, a CPA-only user, and a VIP tag!
      const off506b = (await (
        await apiReq(
          "POST",
          "/api/ledger/offerings",
          {
            name: "Oakridge 506(b) Private Fund",
            slug: "oakridge-506b",
            offeringRule: "506b",
            assetType: "Multifamily",
            location: "Austin, TX",
            targetRaiseCents: 1_000_000_00,
            minimumInvestmentCents: 50_000_00,
          },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const off506c = (await (
        await apiReq(
          "POST",
          "/api/ledger/offerings",
          {
            name: "Harborview 506(c) Public Offering",
            slug: "harborview-506c",
            offeringRule: "506c",
            assetType: "Industrial",
            location: "Dallas, TX",
            targetRaiseCents: 2_000_000_00,
            minimumInvestmentCents: 25_000_00,
          },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const cAlice = (await (
        await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: "Alice", lastName: "Investor", email: "alice@lp.test", status: "active_investor" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      const cBob = (await (
        await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: "Bob", lastName: "Tagged", email: "bob@lp.test", status: "prospect" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const pAlice = (await (
        await apiReq(
          "POST",
          `/api/crm/contacts/${cAlice.id}/profiles`,
          { profileName: "Alice Trust", entityType: "trust", legalName: "Alice Revocable Trust" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      const pBob = (await (
        await apiReq(
          "POST",
          `/api/crm/contacts/${cBob.id}/profiles`,
          { profileName: "Bob Holdings LLC", entityType: "llc", legalName: "Bob Holdings LLC" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const vipTag = (await (
        await apiReq("POST", "/api/crm/tags", { name: "VIP-506b", color: "#10b981" }, { cookie: adminCookie, envOverride: testEnv })
      ).json()) as { id: string };
      await apiReq(
        "PATCH",
        `/api/crm/contacts/${cBob.id}`,
        { tagIds: [vipTag.id] },
        { cookie: adminCookie, envOverride: testEnv }
      );

      // Seed active user accounts for Alice, Bob, and Clara (cpa_tax_only)
      const nowIso = new Date().toISOString();
      const aliceUserId = crypto.randomUUID();
      const bobUserId = crypto.randomUUID();
      const cpaUserId = crypto.randomUUID();
      const [aliceHash, bobHash, cpaHash] = await Promise.all([
        hashPassword("Alice-Deal-Pass-2026!"),
        hashPassword("Bob-Deal-Pass-2026!"),
        hashPassword("Clara-Cpa-Pass-2026!"),
      ]);
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'alice@lp.test', 'Alice Investor', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(aliceUserId, aliceHash, nowIso),
        env.DB.prepare("UPDATE contacts SET user_id = ?1 WHERE id = ?2").bind(aliceUserId, cAlice.id),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'bob@lp.test', 'Bob Tagged', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(bobUserId, bobHash, nowIso),
        env.DB.prepare("UPDATE contacts SET user_id = ?1 WHERE id = ?2").bind(bobUserId, cBob.id),
        env.DB.prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
           VALUES (?1, 'clara@cpa.test', 'Clara CPA', 'investor', ?2, 0, 1, ?3, ?3)`
        ).bind(cpaUserId, cpaHash, nowIso),
      ]);

      // Give Clara `cpa_tax_only` share on Alice's profile (must NEVER grant 506(b) deal room access!)
      await apiReq(
        "POST",
        `/api/crm/profiles/${pAlice.id}/shares`,
        { sharedWithUserId: cpaUserId, permission: "cpa_tax_only" },
        { cookie: adminCookie, envOverride: testEnv }
      );

      const aliceCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/login",
          { email: "alice@lp.test", password: "Alice-Deal-Pass-2026!", turnstileToken: "ts-a" },
          { envOverride: testEnv, ip: "198.51.100.11" }
        )
      );
      const bobCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/login",
          { email: "bob@lp.test", password: "Bob-Deal-Pass-2026!", turnstileToken: "ts-b" },
          { envOverride: testEnv, ip: "198.51.100.12" }
        )
      );
      const cpaCookie = extractCookie(
        await apiReq(
          "POST",
          "/api/auth/login",
          { email: "clara@cpa.test", password: "Clara-Cpa-Pass-2026!", turnstileToken: "ts-c" },
          { envOverride: testEnv, ip: "198.51.100.13" }
        )
      );

      // 3. SEC Reg D Safeguard: 506(b) offering CANNOT be configured as public_506c (400 REG_D_VISIBILITY_MISMATCH)!
      const badVisRes = await apiReq(
        "PUT",
        `/api/deal-rooms/${off506b.id}`,
        {
          visibility: "public_506c",
          isPublished: true,
          headline: "Illegal public 506b attempt",
          summaryHtml: "<p>Should be rejected</p>",
        },
        { cookie: adminCookie, envOverride: testEnv }
      );
      expect(badVisRes.status).toBe(400);
      expect(((await badVisRes.json()) as { code: string }).code).toBe("REG_D_VISIBILITY_MISMATCH");

      // Configure 506(b) private gated deal room (published) with XSS payload stripped!
      expect(
        (
          await apiReq(
            "PUT",
            `/api/deal-rooms/${off506b.id}`,
            {
              visibility: "private_506b",
              isPublished: true,
              headline: "Private Value-Add Multifamily",
              summaryHtml: '<p>Strong yield</p><script>alert(1)</script><img src=x onerror=alert(2)>',
              targetIrrBps: 1750,
              targetEquityMultipleBps: 19000,
              holdPeriodMonths: 60,
              minimumInvestmentCents: 50_000_00,
              fundingDeadline: "2027-06-30",
              allowSoftCommitments: true,
              waitlistEnabled: true,
              surveyQuestion: "Are you interested in allocating to Oakridge?",
            },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);

      // Configure 506(c) public deal room initially UNPUBLISHED (must stay hidden from public routes!)
      expect(
        (
          await apiReq(
            "PUT",
            `/api/deal-rooms/${off506c.id}`,
            {
              visibility: "public_506c",
              isPublished: false,
              headline: "Draft Public Industrial Fund",
              summaryHtml: "<p>Draft summary</p>",
              minimumInvestmentCents: 25_000_00,
              allowSoftCommitments: true,
              waitlistEnabled: true,
            },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);

      // Public routes MUST NOT leak private_506b OR unpublished public_506c!
      const pubEmpty = (await (
        await apiReq("GET", "/api/public/deal-rooms", null, { envOverride: testEnv })
      ).json()) as { dealRooms: unknown[] };
      expect(pubEmpty.dealRooms).toHaveLength(0);
      expect(
        (await apiReq("GET", "/api/public/deal-rooms/oakridge-506b", null, { envOverride: testEnv })).status
      ).toBe(404);
      expect(
        (await apiReq("GET", "/api/public/deal-rooms/harborview-506c", null, { envOverride: testEnv })).status
      ).toBe(404);

      // Publish the 506(c) deal room + add custom tab!
      expect(
        (
          await apiReq(
            "PUT",
            `/api/deal-rooms/${off506c.id}`,
            {
              visibility: "public_506c",
              isPublished: true,
              headline: "Dallas Logistics Class-A Portfolio",
              summaryHtml: "<p>Institutional logistics opportunity</p><script>evil()</script>",
              targetIrrBps: 1550,
              targetEquityMultipleBps: 17500,
              holdPeriodMonths: 48,
              minimumInvestmentCents: 25_000_00,
              allowSoftCommitments: true,
              waitlistEnabled: true,
            },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);

      const tab506b = await apiReq(
        "POST",
        `/api/deal-rooms/${off506b.id}/tabs`,
        {
          title: "Business Plan",
          slug: "business-plan",
          bodyHtml: "<p>Unit renovations</p><iframe src='https://evil.example'></iframe>",
          sortOrder: 1,
        },
        { cookie: adminCookie, envOverride: testEnv }
      );
      expect(tab506b.status).toBe(201);

      const tab506c = await apiReq(
        "POST",
        `/api/deal-rooms/${off506c.id}/tabs`,
        { title: "Market Overview", slug: "market", bodyHtml: "<p>DFW industrial growth</p>", sortOrder: 1 },
        { cookie: adminCookie, envOverride: testEnv }
      );
      expect(tab506c.status).toBe(201);

      // 4. Upload encrypted offering images + offering memo PDF; attach images to galleries!
      const uploadDoc = async (opts: {
        bytes: Uint8Array;
        filename: string;
        contentType: string;
        offeringId: string;
        category: string;
        title: string;
      }) => {
        const fd = new FormData();
        fd.append("file", new File([opts.bytes as unknown as BlobPart], opts.filename, { type: opts.contentType }));
        fd.append("title", opts.title);
        fd.append("category", opts.category);
        fd.append("offeringId", opts.offeringId);
        const res = await apiReq("POST", "/api/documents", fd, { cookie: adminCookie, envOverride: testEnv });
        expect(res.status).toBe(201);
        return (await res.json()) as { id: string };
      };

      const img506b = await uploadDoc({
        bytes: PNG_BYTES,
        filename: "oakridge-hero.png",
        contentType: "image/png",
        offeringId: off506b.id,
        category: "general",
        title: "Oakridge Exterior",
      });
      const memo506b = await uploadDoc({
        bytes: PDF_BYTES,
        filename: "oakridge-om.pdf",
        contentType: "application/pdf",
        offeringId: off506b.id,
        category: "offering_memo",
        title: "Oakridge Offering Memo",
      });
      // Holder-only quarterly report on the same offering MUST NOT be exposed to deal-room prospects unless opted in!
      const holderReport506b = await uploadDoc({
        bytes: PDF_BYTES,
        filename: "oakridge-q3-report.pdf",
        contentType: "application/pdf",
        offeringId: off506b.id,
        category: "quarterly_report",
        title: "Oakridge Q3 Holder Report",
      });
      const img506c = await uploadDoc({
        bytes: PNG_BYTES,
        filename: "harborview-hero.png",
        contentType: "image/png",
        offeringId: off506c.id,
        category: "general",
        title: "Harborview Aerial",
      });

      // Attaching non-image PDF or cross-offering image to gallery MUST fail 400!
      expect(
        (
          await apiReq(
            "POST",
            `/api/deal-rooms/${off506b.id}/gallery`,
            { documentId: memo506b.id, caption: "Not an image" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);
      expect(
        (
          await apiReq(
            "POST",
            `/api/deal-rooms/${off506b.id}/gallery`,
            { documentId: img506c.id, caption: "Wrong offering" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);

      const gal506b = (await (
        await apiReq(
          "POST",
          `/api/deal-rooms/${off506b.id}/gallery`,
          { documentId: img506b.id, caption: "Oakridge Courtyard" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      const gal506c = (await (
        await apiReq(
          "POST",
          `/api/deal-rooms/${off506c.id}/gallery`,
          { documentId: img506c.id, caption: "Harborview Dock" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      // 5. Public 506(c) page, gallery image decryption, view tracking & Turnstile-gated soft commitment!
      const pubList = (await (
        await apiReq("GET", "/api/public/deal-rooms", null, { envOverride: testEnv })
      ).json()) as { dealRooms: Array<{ slug: string }> };
      expect(pubList.dealRooms.map((r) => r.slug)).toEqual(["harborview-506c"]);

      const pubDetailRes = await apiReq("GET", "/api/public/deal-rooms/harborview-506c", null, {
        envOverride: testEnv,
      });
      expect(pubDetailRes.status).toBe(200);
      const pubDetail = (await pubDetailRes.json()) as {
        dealRoom: { summary_html: string };
        tabs: Array<{ slug: string }>;
        gallery: Array<{ id: string }>;
      };
      expect(pubDetail.dealRoom.summary_html).not.toContain("<script");
      expect(pubDetail.tabs.map((t) => t.slug)).toEqual(["market"]);
      expect(pubDetail.gallery).toHaveLength(1);

      // Public 506(c) gallery streams decrypted PNG with strict headers; 506(b) gallery returns 404!
      const pubImgRes = await apiReq(
        "GET",
        `/api/public/deal-rooms/harborview-506c/gallery/${gal506c.id}`,
        null,
        { envOverride: testEnv }
      );
      expect(pubImgRes.status).toBe(200);
      expect(pubImgRes.headers.get("Content-Type")).toBe("image/png");
      expect(pubImgRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(pubImgRes.headers.get("Content-Security-Policy")).toBe("default-src 'none'");
      expect(new Uint8Array(await pubImgRes.arrayBuffer())).toEqual(PNG_BYTES);

      expect(
        (
          await apiReq(
            "GET",
            `/api/public/deal-rooms/oakridge-506b/gallery/${gal506b.id}`,
            null,
            { envOverride: testEnv }
          )
        ).status
      ).toBe(404);

      // Public 506(c) interest rejects missing accreditation (400), bad Turnstile (403), wrong Turnstile action (403), below minimum (400), and succeeds with valid Turnstile!
      expect(
        (
          await apiReq(
            "POST",
            "/api/public/deal-rooms/harborview-506c/interest",
            {
              name: "Prospect One",
              email: "prospect@wealth.test",
              amountCents: 50_000_00,
              accreditedAttestation: false,
              turnstileToken: "ts-deal-1",
            },
            { envOverride: testEnv, ip: "198.51.100.51" }
          )
        ).status
      ).toBe(400);
      expect(
        (
          await apiReq(
            "POST",
            "/api/public/deal-rooms/harborview-506c/interest",
            {
              name: "Prospect One",
              email: "prospect@wealth.test",
              amountCents: 50_000_00,
              accreditedAttestation: true,
              turnstileToken: "bad-turnstile-token",
            },
            { envOverride: testEnv, ip: "198.51.100.52" }
          )
        ).status
      ).toBe(403);
      expect(
        (
          await apiReq(
            "POST",
            "/api/public/deal-rooms/harborview-506c/interest",
            {
              name: "Prospect One",
              email: "prospect@wealth.test",
              amountCents: 50_000_00,
              accreditedAttestation: true,
              turnstileToken: "wrong-action-token",
            },
            { envOverride: testEnv, ip: "198.51.100.53" }
          )
        ).status
      ).toBe(403);
      expect(
        (
          await apiReq(
            "POST",
            "/api/public/deal-rooms/harborview-506c/interest",
            {
              name: "Prospect One",
              email: "prospect@wealth.test",
              amountCents: 10_000_00, // below $25k minimum
              accreditedAttestation: true,
              turnstileToken: "ts-deal-min",
            },
            { envOverride: testEnv, ip: "198.51.100.54" }
          )
        ).status
      ).toBe(400);

      const pubCommitRes = await apiReq(
        "POST",
        "/api/public/deal-rooms/harborview-506c/interest",
        {
          name: "Prospect One",
          email: "prospect@wealth.test",
          amountCents: 100_000_00,
          accreditedAttestation: true,
          notes: "Family office allocation",
          turnstileToken: "ts-deal-ok",
        },
        { envOverride: testEnv, ip: "198.51.100.55" }
      );
      expect(pubCommitRes.status).toBe(201);
      expect(((await pubCommitRes.json()) as { status: string }).status).toBe("submitted");

      // Public 506(c) view telemetry recorded
      expect(
        (
          await apiReq(
            "POST",
            "/api/public/deal-rooms/harborview-506c/views",
            { tabSlug: "market", durationSeconds: 45 },
            { envOverride: testEnv, ip: "198.51.100.55" }
          )
        ).status
      ).toBe(200);

      // 6. Private 506(b) Investor & Tag Access Control (Alice, Bob, Clara CPA)!
      // Initially neither Alice nor Bob nor Clara has access to oakridge-506b (only harborview-506c)
      const aliceInitialList = (await (
        await apiReq("GET", "/api/portal/deal-rooms", null, { cookie: aliceCookie, envOverride: testEnv })
      ).json()) as { dealRooms: Array<{ slug: string }> };
      expect(aliceInitialList.dealRooms.map((r) => r.slug)).toEqual(["harborview-506c"]);
      expect(
        (await apiReq("GET", "/api/portal/deal-rooms/oakridge-506b", null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(404);
      expect(
        (
          await apiReq("GET", `/api/deal-rooms/${off506b.id}/gallery/${gal506b.id}/image`, null, {
            cookie: aliceCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(403);
      expect(
        (await apiReq("GET", `/api/documents/${memo506b.id}/download`, null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(403);

      // Grant direct contact access to Alice + tag access (`VIP-506b`) for Bob!
      const aliceGrant = (await (
        await apiReq(
          "POST",
          `/api/deal-rooms/${off506b.id}/access`,
          { contactId: cAlice.id },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      expect(
        (
          await apiReq(
            "POST",
            `/api/deal-rooms/${off506b.id}/access`,
            { tagId: vipTag.id },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(201);

      // Before attaching memo506b to deal_room_documents, NEITHER memo506b NOR holderReport506b is listed or downloadable by prospect Alice!
      const alice506bBeforeAttach = (await (
        await apiReq("GET", "/api/portal/deal-rooms/oakridge-506b", null, { cookie: aliceCookie, envOverride: testEnv })
      ).json()) as { documents: Array<{ id: string }> };
      expect(alice506bBeforeAttach.documents).toHaveLength(0);
      expect(
        (await apiReq("GET", `/api/documents/${holderReport506b.id}/download`, null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(403);
      expect(
        (await apiReq("GET", `/api/documents/${memo506b.id}/download`, null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(403);

      // Sponsor explicitly opts ONLY memo506b into deal_room_documents!
      expect(
        (
          await apiReq(
            "POST",
            `/api/deal-rooms/${off506b.id}/documents`,
            { documentId: memo506b.id, sortOrder: 1 },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(201);

      // Alice AND Bob can now access oakridge-506b, gallery image, AND opted-in memo506b; holderReport506b is STILL 403; Clara (cpa_tax_only) STILL gets 404/403!
      const alice506bRes = await apiReq("GET", "/api/portal/deal-rooms/oakridge-506b", null, {
        cookie: aliceCookie,
        envOverride: testEnv,
      });
      expect(alice506bRes.status).toBe(200);
      const alice506b = (await alice506bRes.json()) as {
        dealRoom: { summary_html: string };
        tabs: Array<{ body_html: string }>;
        documents: Array<{ id: string }>;
      };
      expect(alice506b.dealRoom.summary_html).not.toContain("<script");
      expect(alice506b.dealRoom.summary_html).not.toContain("onerror");
      expect(alice506b.tabs[0]!.body_html).not.toContain("<iframe");
      expect(alice506b.documents.map((d) => d.id)).toEqual([memo506b.id]);

      expect(
        (await apiReq("GET", "/api/portal/deal-rooms/oakridge-506b", null, { cookie: bobCookie, envOverride: testEnv })).status
      ).toBe(200);
      expect(
        (await apiReq("GET", "/api/portal/deal-rooms/oakridge-506b", null, { cookie: cpaCookie, envOverride: testEnv })).status
      ).toBe(404);
      expect(
        (await apiReq("GET", `/api/documents/${memo506b.id}/download`, null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(200);
      expect(
        (await apiReq("GET", `/api/documents/${holderReport506b.id}/download`, null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(403);
      expect(
        (await apiReq("GET", `/api/documents/${memo506b.id}/download`, null, { cookie: cpaCookie, envOverride: testEnv })).status
      ).toBe(403);
      const authImgRes = await apiReq(
        "GET",
        `/api/deal-rooms/${off506b.id}/gallery/${gal506b.id}/image`,
        null,
        { cookie: aliceCookie, envOverride: testEnv }
      );
      expect(authImgRes.status).toBe(200);
      expect(new Uint8Array(await authImgRes.arrayBuffer())).toEqual(PNG_BYTES);

      // 7. Authenticated LP Soft Commitments, Explicit Attestation, Profile IDOR guard, Withdrawal, Sponsor Review & Offering Insights!
      // Portal soft commitment MUST require explicit accreditedAttestation: true (missing or false -> 400)!
      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/deal-rooms/${off506b.id}/soft-commitments`,
            { profileId: pAlice.id, amountCents: 150_000_00 },
            { cookie: aliceCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);
      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/deal-rooms/${off506b.id}/soft-commitments`,
            { profileId: pAlice.id, amountCents: 150_000_00, accreditedAttestation: false },
            { cookie: aliceCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);

      // Alice CANNOT commit on Bob's profile (403)!
      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/deal-rooms/${off506b.id}/soft-commitments`,
            { profileId: pBob.id, amountCents: 100_000_00, accreditedAttestation: true },
            { cookie: aliceCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(403);

      // Alice submits a valid $150k soft commitment on her own profile with explicit accreditedAttestation: true
      const aliceCommitRes = await apiReq(
        "POST",
        `/api/portal/deal-rooms/${off506b.id}/soft-commitments`,
        {
          profileId: pAlice.id,
          amountCents: 150_000_00,
          accreditedAttestation: true,
          notes: "Ready to fund in Q2",
        },
        { cookie: aliceCookie, envOverride: testEnv }
      );
      expect(aliceCommitRes.status).toBe(201);
      const aliceCommit = (await aliceCommitRes.json()) as { id: string; status: string };
      expect(aliceCommit.status).toBe("submitted");

      // Bob submits a $75k commitment then withdraws it; Alice cannot withdraw Bob's; sponsor cannot approve a withdrawn commitment (409)!
      const bobCommit = (await (
        await apiReq(
          "POST",
          `/api/portal/deal-rooms/${off506b.id}/soft-commitments`,
          { profileId: pBob.id, amountCents: 75_000_00, accreditedAttestation: true },
          { cookie: bobCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      expect(
        (
          await apiReq(
            "DELETE",
            `/api/portal/deal-rooms/${off506b.id}/soft-commitments/${bobCommit.id}`,
            null,
            { cookie: aliceCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(404);
      expect(
        (
          await apiReq(
            "DELETE",
            `/api/portal/deal-rooms/${off506b.id}/soft-commitments/${bobCommit.id}`,
            null,
            { cookie: bobCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/deal-rooms/${off506b.id}/soft-commitments/${bobCommit.id}`,
            { status: "approved" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(409);

      // Sponsor approves Alice's commitment!
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/deal-rooms/${off506b.id}/soft-commitments/${aliceCommit.id}`,
            { status: "approved", notes: "Allocation confirmed" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);

      // Record LP views + sponsor preview (sponsor preview must NOT inflate insights) + LP survey response
      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/deal-rooms/${off506b.id}/views`,
            { tabSlug: "overview", durationSeconds: 90 },
            { cookie: aliceCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/deal-rooms/${off506b.id}/views`,
            { tabSlug: "business-plan", durationSeconds: 120 },
            { cookie: bobCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      const sponsorPreviewView = (await (
        await apiReq(
          "POST",
          `/api/portal/deal-rooms/${off506b.id}/views`,
          { tabSlug: "overview", durationSeconds: 30 },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { recorded: boolean };
      expect(sponsorPreviewView.recorded).toBe(false);

      expect(
        (
          await apiReq(
            "POST",
            `/api/portal/deal-rooms/${off506b.id}/survey`,
            { interestLevel: "high", feedback: "Love the Austin submarket comps" },
            { cookie: aliceCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);

      // Verify Offering Insights aggregates accurately!
      const insightsRes = await apiReq("GET", `/api/deal-rooms/${off506b.id}/insights`, null, {
        cookie: adminCookie,
        envOverride: testEnv,
      });
      expect(insightsRes.status).toBe(200);
      const insights = (await insightsRes.json()) as {
        views: { totalViews: number; uniqueAuthenticatedViewers: number; totalDurationSeconds: number };
        softCommitmentsByStatus: Array<{ status: string; count: number; total_cents: number }>;
        survey: { breakdown: Array<{ interest_level: string; count: number }> };
      };
      expect(insights.views.totalViews).toBe(2);
      expect(insights.views.uniqueAuthenticatedViewers).toBe(2);
      expect(insights.views.totalDurationSeconds).toBe(210);
      expect(insights.softCommitmentsByStatus.find((s) => s.status === "approved")?.total_cents).toBe(150_000_00);
      expect(insights.survey.breakdown).toEqual([{ interest_level: "high", count: 1 }]);

      // Revoking Alice's contact grant immediately removes her access to oakridge-506b!
      expect(
        (
          await apiReq("DELETE", `/api/deal-rooms/${off506b.id}/access/${aliceGrant.id}`, null, {
            cookie: adminCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(200);
      expect(
        (await apiReq("GET", "/api/portal/deal-rooms/oakridge-506b", null, { cookie: aliceCookie, envOverride: testEnv })).status
      ).toBe(404);

      // 8. Downgrading a 506(c) offering to 506(b) atomically revokes public_506c visibility in DB AND removes from public routes!
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/ledger/offerings/${off506c.id}`,
            { offeringRule: "506b" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      const sponsorRoomAfterDowngrade = (await (
        await apiReq("GET", `/api/deal-rooms/${off506c.id}`, null, { cookie: adminCookie, envOverride: testEnv })
      ).json()) as { dealRoom: { visibility: string } };
      expect(sponsorRoomAfterDowngrade.dealRoom.visibility).toBe("private_506b");
      expect(
        (await apiReq("GET", "/api/public/deal-rooms/harborview-506c", null, { envOverride: testEnv })).status
      ).toBe(404);
      const pubAfterDowngrade = (await (
        await apiReq("GET", "/api/public/deal-rooms", null, { envOverride: testEnv })
      ).json()) as { dealRooms: unknown[] };
      expect(pubAfterDowngrade.dealRooms).toHaveLength(0);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
