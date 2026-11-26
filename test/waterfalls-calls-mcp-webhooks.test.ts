import { applyD1Migrations, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { encodeBase64 } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import type { EmailMessageBuilder } from "@server/env";
import { app } from "@server/index";
import { invalidateKeyRingCache } from "@server/security/keyring-runtime";
import { generateTotpCodeForStep } from "@server/security/totp";
import { signWebhookPayload, validateWebhookTargetUrl } from "@server/security/webhooks";
import {
  allocateProRataCents,
  computeAccruedPreferredCents,
  computeYearFraction,
  runWaterfallCalculation,
  type WaterfallHoldingInput,
  type WaterfallModelConfig,
} from "@server/waterfall/engine";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 29 + 3) & 0xff))
);
const MASTER_KEY_V2 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 41 + 19) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 61 + 7) & 0xff))
);
const CANONICAL_HOST = "ops.creinvestor.app";
const ORIGIN = `https://${CANONICAL_HOST}`;

function extractCookie(res: Response): string {
  const setCookie = res.headers.get("Set-Cookie");
  if (!setCookie) throw new Error(`Missing Set-Cookie header (status=${res.status})`);
  return setCookie.split(";")[0]!;
}

async function apiReq(
  method: string,
  path: string,
  body: Record<string, unknown> | FormData | null,
  options?: {
    cookie?: string;
    authorization?: string;
    omitOrigin?: boolean;
    envOverride?: Partial<typeof env>;
    ctx?: ExecutionContext;
  }
): Promise<Response> {
  const url = path.startsWith("http") ? path : `${ORIGIN}${path}`;
  const headers: Record<string, string> = {};
  if (!options?.omitOrigin) {
    headers.Origin = new URL(url).origin;
    headers["Sec-Fetch-Site"] = "same-origin";
  }
  if (options?.cookie) headers.Cookie = options.cookie;
  if (options?.authorization) headers.Authorization = options.authorization;
  let reqBody: BodyInit | undefined;
  if (body instanceof FormData) {
    reqBody = body;
  } else if (body !== null) {
    headers["Content-Type"] = "application/json";
    reqBody = JSON.stringify(body);
  }
  const req = new Request(url, { method, headers, body: reqBody });
  return app.fetch(req, { ...env, ...(options?.envOverride ?? {}) }, options?.ctx);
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

describe("Commit 9 Unit Tests: Multi-Tier Waterfall Engine & Webhook SSRF Guard", () => {
  it("allocateProRataCents preserves exact pennies deterministically via Largest-Remainder", () => {
    const split1 = allocateProRataCents(10_000, [
      { id: "h-c", weight: 1 },
      { id: "h-a", weight: 1 },
      { id: "h-b", weight: 1 },
    ]);
    const split2 = allocateProRataCents(10_000, [
      { id: "h-b", weight: 1 },
      { id: "h-c", weight: 1 },
      { id: "h-a", weight: 1 },
    ]);
    expect(split1.get("h-a")).toBe(3334);
    expect(split1.get("h-b")).toBe(3333);
    expect(split1.get("h-c")).toBe(3333);
    expect([...split1.values()].reduce((s, v) => s + v, 0)).toBe(10_000);
    // Input order must not alter deterministic penny tie-breaking
    expect(split2.get("h-a")).toBe(split1.get("h-a"));
    expect(split2.get("h-b")).toBe(split1.get("h-b"));
    expect(split2.get("h-c")).toBe(split1.get("h-c"));
  });

  it("supports Actual/365 vs 30/360 day-counts and simple vs annual vs quarterly compounding", () => {
    // 2024 is a leap year: 2024-01-01 to 2025-01-01 is 366 actual days vs 360 30/360 days
    expect(computeYearFraction("2024-01-01", "2025-01-01", "actual_365")).toBeCloseTo(366 / 365, 6);
    expect(computeYearFraction("2024-01-01", "2025-01-01", "30_360")).toBeCloseTo(1.0, 6);

    const holding: WaterfallHoldingInput = {
      holdingId: "h1",
      profileId: "p1",
      recipientLabel: "Investor One",
      offeringClassId: null,
      committedCents: 10_000_000,
      fundedCents: 10_000_000,
      priorDistributionsCents: 0,
      priorRocCents: 0,
      cashflows: [{ date: "2024-01-01", amountCents: -10_000_000, txType: "contribution" }],
    };

    const simple = computeAccruedPreferredCents({
      holding,
      rateBps: 800,
      asOfDate: "2026-01-01",
      dayCount: "30_360",
      compounding: "simple",
      priorPrefPaidCents: 0,
    });
    const annual = computeAccruedPreferredCents({
      holding,
      rateBps: 800,
      asOfDate: "2026-01-01",
      dayCount: "30_360",
      compounding: "annual",
      priorPrefPaidCents: 0,
    });
    const quarterly = computeAccruedPreferredCents({
      holding,
      rateBps: 800,
      asOfDate: "2026-01-01",
      dayCount: "30_360",
      compounding: "quarterly",
      priorPrefPaidCents: 0,
    });

    // $100,000 at 8% for 2 years: simple = $16,000, annual = $16,640, quarterly = $17,165.94
    expect(simple).toBe(1_600_000);
    expect(annual).toBe(1_664_000);
    expect(quarterly).toBeGreaterThan(annual);
  });

  it("executes full European multi-tier waterfall (Pref -> ROC -> GP Catch-Up -> IRR/EM Hurdle -> Residual + Co-GP JV split) with exact penny conservation", () => {
    const holdings: WaterfallHoldingInput[] = [
      {
        holdingId: "h-1",
        profileId: "p-1",
        recipientLabel: "Alpha LP",
        offeringClassId: "class-a",
        committedCents: 6_000_000,
        fundedCents: 6_000_000,
        priorDistributionsCents: 0,
        priorRocCents: 0,
        cashflows: [{ date: "2025-01-01", amountCents: -6_000_000, txType: "contribution" }],
      },
      {
        holdingId: "h-2",
        profileId: "p-2",
        recipientLabel: "Beta LP",
        offeringClassId: "class-b",
        committedCents: 4_000_000,
        fundedCents: 4_000_000,
        priorDistributionsCents: 0,
        priorRocCents: 0,
        cashflows: [{ date: "2025-01-01", amountCents: -4_000_000, txType: "contribution" }],
      },
    ];

    const model: WaterfallModelConfig = {
      mode: "european",
      dayCount: "30_360",
      compounding: "simple",
      tiers: [
        { type: "preferred_return", rateBps: 800, offeringClassId: "class-a", label: "Class A 8% Pref" },
        { type: "preferred_return", rateBps: 800, offeringClassId: "class-b", label: "Class B 8% Pref" },
        { type: "return_of_capital", label: "Return of Capital" },
        {
          type: "gp_catch_up",
          catchUpShareBps: 10_000,
          targetGpShareBps: 2_000,
          gpSplits: [
            { label: "Lead Sponsor GP", shareBps: 6_000 },
            { label: "Co-GP JV Partner", shareBps: 4_000 },
          ],
          label: "GP 100% Catch-Up to 20%",
        },
        {
          type: "split_hurdle",
          lpShareBps: 8_000,
          gpShareBps: 2_000,
          hurdleEquityMultipleBps: 15_000, // 1.50x
          hurdleIrrBps: 1_500, // 15% IRR
          gpSplits: [
            { label: "Lead Sponsor GP", shareBps: 6_000 },
            { label: "Co-GP JV Partner", shareBps: 4_000 },
          ],
          label: "80/20 to 1.50x & 15% IRR",
        },
        {
          type: "residual_split",
          lpShareBps: 7_000,
          gpShareBps: 3_000,
          gpSplits: [
            { label: "Lead Sponsor GP", shareBps: 6_000 },
            { label: "Co-GP JV Partner", shareBps: 4_000 },
          ],
          label: "70/30 Residual",
        },
      ],
    };

    const res = runWaterfallCalculation({
      distributableCents: 20_000_001, // odd penny to test conservation
      asOfDate: "2026-01-01",
      model,
      holdings,
    });

    expect(res.totalLpCents + res.totalGpCents).toBe(20_000_001);
    const allocSum = res.allocations.reduce((s, a) => s + a.amountCents, 0);
    expect(allocSum).toBe(20_000_001);
    // Class A 8% pref on $60k = $4,800; Class B 8% pref on $40k = $3,200; ROC = $100k; GP catch-up to 20% = $2,000
    expect(res.tierSummaries[0]!.allocatedCents).toBe(480_000);
    expect(res.tierSummaries[1]!.allocatedCents).toBe(320_000);
    expect(res.tierSummaries[2]!.allocatedCents).toBe(10_000_000);
    expect(res.tierSummaries[3]!.gpCents).toBe(200_000);
    // Verify Co-GP JV split 60/40 on GP allocations
    const leadGp = res.allocations
      .filter((a) => a.recipientRole === "gp")
      .reduce((s, a) => s + a.amountCents, 0);
    const coGp = res.allocations
      .filter((a) => a.recipientRole === "co_gp")
      .reduce((s, a) => s + a.amountCents, 0);
    expect(leadGp + coGp).toBe(res.totalGpCents);
    expect(Math.round((leadGp / res.totalGpCents) * 100)).toBe(60);
    expect(Math.round((coGp / res.totalGpCents) * 100)).toBe(40);

    // Multi-class priority under cash constraint: $5,000 pays Class A ($4,800) in full and only $200 to Class B!
    const constrained = runWaterfallCalculation({
      distributableCents: 500_000,
      asOfDate: "2026-01-01",
      model,
      holdings,
    });
    expect(constrained.tierSummaries[0]!.allocatedCents).toBe(480_000);
    expect(constrained.tierSummaries[1]!.allocatedCents).toBe(20_000);
    expect(constrained.totalGpCents).toBe(0);
  });

  it("diverges properly between American (deal-by-deal) and European (whole-fund) modes & conserves pennies on zero-funded holdings", () => {
    // Holding 1 already got 100% ROC + pref back; Holding 2 has $100k unreturned capital.
    const holdings: WaterfallHoldingInput[] = [
      {
        holdingId: "h-matured",
        profileId: "p-1",
        recipientLabel: "Matured Tranche LP",
        offeringClassId: null,
        committedCents: 10_000_000,
        fundedCents: 10_000_000,
        priorDistributionsCents: 11_000_000,
        priorRocCents: 10_000_000,
        cashflows: [
          { date: "2025-01-01", amountCents: -10_000_000, txType: "contribution" },
          { date: "2025-12-31", amountCents: 10_000_000, txType: "return_of_capital" },
          { date: "2025-12-31", amountCents: 1_000_000, txType: "distribution" },
        ],
      },
      {
        holdingId: "h-new",
        profileId: "p-2",
        recipientLabel: "Unreturned Tranche LP",
        offeringClassId: null,
        committedCents: 10_000_000,
        fundedCents: 10_000_000,
        priorDistributionsCents: 0,
        priorRocCents: 0,
        cashflows: [{ date: "2025-01-01", amountCents: -10_000_000, txType: "contribution" }],
      },
    ];
    const baseTiers: WaterfallModelConfig["tiers"] = [
      { type: "preferred_return", rateBps: 800 },
      { type: "return_of_capital" },
      { type: "residual_split", lpShareBps: 8_000, gpShareBps: 2_000 },
    ];

    const euro = runWaterfallCalculation({
      distributableCents: 5_000_000,
      asOfDate: "2026-01-01",
      model: { mode: "european", dayCount: "30_360", compounding: "simple", tiers: baseTiers },
      holdings,
    });
    const amer = runWaterfallCalculation({
      distributableCents: 5_000_000,
      asOfDate: "2026-01-01",
      model: { mode: "american", dayCount: "30_360", compounding: "simple", tiers: baseTiers },
      holdings,
    });

    // In European mode, all $50k goes to unreturned pref + ROC on Holding 2 -> GP gets $0
    expect(euro.totalGpCents).toBe(0);
    expect(euro.totalLpCents).toBe(5_000_000);
    // In American mode, Holding 1's $25k tranche is already past pref+ROC -> GP gets 20% promote ($5,000)!
    expect(amer.totalGpCents).toBe(500_000);
    expect(amer.totalLpCents).toBe(4_500_000);
    expect(amer.allocations.reduce((s, a) => s + a.amountCents, 0)).toBe(5_000_000);

    // Zero-funded/zero-committed edge case still conserves 100% of distributableCents
    const zeroHoldings: WaterfallHoldingInput[] = [
      {
        holdingId: "hz-1",
        profileId: "pz-1",
        recipientLabel: "Zero LP A",
        offeringClassId: null,
        committedCents: 0,
        fundedCents: 0,
        priorDistributionsCents: 0,
        priorRocCents: 0,
        cashflows: [],
      },
      {
        holdingId: "hz-2",
        profileId: "pz-2",
        recipientLabel: "Zero LP B",
        offeringClassId: null,
        committedCents: 0,
        fundedCents: 0,
        priorDistributionsCents: 0,
        priorRocCents: 0,
        cashflows: [],
      },
    ];
    const zeroRes = runWaterfallCalculation({
      distributableCents: 1_001,
      asOfDate: "2026-01-01",
      model: { mode: "european", dayCount: "30_360", compounding: "simple", tiers: baseTiers },
      holdings: zeroHoldings,
    });
    expect(zeroRes.allocations.reduce((s, a) => s + a.amountCents, 0)).toBe(1_001);
  });

  it("validateWebhookTargetUrl blocks SSRF vectors (HTTP, IPv4/IPv6, localhost, trailing dot, non-443, credentials, own canonical domain)", () => {
    expect(validateWebhookTargetUrl("https://hooks.partner.example/creinvestor", { canonicalDomain: CANONICAL_HOST }).ok).toBe(true);
    expect(validateWebhookTargetUrl(`https://${CANONICAL_HOST}/api/health`, { canonicalDomain: CANONICAL_HOST }).ok).toBe(false);
    expect(validateWebhookTargetUrl("http://hooks.partner.example/creinvestor").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://127.0.0.1/hook").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://169.254.169.254/latest/meta-data").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://[::1]/hook").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://localhost/hook").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://localhost./hook").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://service.internal./hook").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://metadata.google.internal/computeMetadata").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://hooks.partner.example:8443/hook").ok).toBe(false);
    expect(validateWebhookTargetUrl("https://user:pass@hooks.partner.example/hook").ok).toBe(false);
  });

  it("accrues preferred return piecewise across mid-fund model versions without retroactive rate inflation (S4)", () => {
    const holding: WaterfallHoldingInput = {
      holdingId: "h-pw",
      profileId: "p-pw",
      recipientLabel: "Piecewise LP",
      offeringClassId: null,
      committedCents: 10_000_000,
      fundedCents: 10_000_000,
      priorDistributionsCents: 0,
      priorRocCents: 0,
      cashflows: [{ date: "2025-01-01", amountCents: -10_000_000, txType: "contribution" }],
    };
    const pref = computeAccruedPreferredCents({
      holding,
      rateBps: 1_000,
      asOfDate: "2027-01-01",
      dayCount: "30_360",
      compounding: "simple",
      priorPrefPaidCents: 0,
      rateSchedule: [
        { effectiveFrom: "2025-01-01", rateBps: 800, compounding: "simple", dayCount: "30_360" },
        { effectiveFrom: "2026-01-01", rateBps: 1_000, compounding: "simple", dayCount: "30_360" },
      ],
    });
    // Year 1 @ 8% ($8,000) + Year 2 @ 10% ($10,000) = exact $18,000 (NOT $20,000 retroactive!)
    expect(pref).toBe(1_800_000);

    // Should-Fix #1: Adding pref mid-fund (v1 = 0% on 2025-01-01, v2 = 8% on 2026-01-01) must NOT accrue in 2025!
    const addedMidFund = computeAccruedPreferredCents({
      holding,
      rateBps: 800,
      asOfDate: "2026-07-01",
      dayCount: "30_360",
      compounding: "simple",
      priorPrefPaidCents: 0,
      rateSchedule: [
        { effectiveFrom: "2025-01-01", rateBps: 0, compounding: "simple", dayCount: "30_360" },
        { effectiveFrom: "2026-01-01", rateBps: 800, compounding: "simple", dayCount: "30_360" },
      ],
    });
    // Only 6 months of 8% on $100k = $4,000 (NOT 1.5 years = $12,000!)
    expect(addedMidFund).toBe(400_000);

    // Should-Fix #5: Annual compounding after full Year 1 pref payment ($80k on $1M) owes exact $80k in Year 2 (NOT $86.4k!)
    const interimPaidHolding: WaterfallHoldingInput = {
      holdingId: "h-cmp",
      profileId: "p-cmp",
      recipientLabel: "Compounding LP",
      offeringClassId: null,
      committedCents: 100_000_000,
      fundedCents: 100_000_000,
      priorDistributionsCents: 8_000_000,
      priorRocCents: 0,
      cashflows: [
        { date: "2024-01-01", amountCents: -100_000_000, txType: "contribution" },
        { date: "2025-01-01", amountCents: 8_000_000, txType: "distribution" },
      ],
    };
    const year2Annual = computeAccruedPreferredCents({
      holding: interimPaidHolding,
      rateBps: 800,
      asOfDate: "2026-01-01",
      dayCount: "30_360",
      compounding: "annual",
      priorPrefPaidCents: 8_000_000,
    });
    expect(year2Annual).toBe(8_000_000);

    // Negative funded adjustment (-$100k on $1M) lowers pref accrual base to $900k ($72k @ 8%)!
    const adjustedHolding: WaterfallHoldingInput = {
      holdingId: "h-adj",
      profileId: "p-adj",
      recipientLabel: "Adjusted LP",
      offeringClassId: null,
      committedCents: 100_000_000,
      fundedCents: 90_000_000,
      priorDistributionsCents: 0,
      priorRocCents: 0,
      cashflows: [
        { date: "2025-01-01", amountCents: -100_000_000, txType: "contribution" },
        { date: "2025-01-01", amountCents: 10_000_000, txType: "adjustment" },
      ],
    };
    const adjustedPref = computeAccruedPreferredCents({
      holding: adjustedHolding,
      rateBps: 800,
      asOfDate: "2026-01-01",
      dayCount: "30_360",
      compounding: "simple",
      priorPrefPaidCents: 0,
    });
    expect(adjustedPref).toBe(7_200_000);
  });
});

describe("Commit 9 End-to-End (workerd): Waterfalls, Capital Calls, Fraud-Controlled Distributions, Read-Only OAuth MCP & Signed Webhooks", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("runs complete lifecycle: versioned waterfalls, capital calls, fraud-held distribution batches, OAuth MCP scopes/revocation, and signed webhooks across key rotation", async () => {
    const sentEmails: EmailMessageBuilder[] = [];
    const webhookRequests: Array<{
      url: string;
      headers: Record<string, string>;
      body: string;
      redirect?: RequestRedirect;
    }> = [];

    const testEnv: Partial<typeof env> = {
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      SETUP_TOKEN,
      TURNSTILE_SITE_KEY: "0x4AAAAAA_c9_site",
      TURNSTILE_SECRET_KEY: "0x4AAAAAA_c9_secret",
      EMAIL: {
        send: async (msg: EmailMessageBuilder) => {
          sentEmails.push(msg);
          return { messageId: `msg-${sentEmails.length}` };
        },
      },
    };
    await setAuditSequencerSecrets({ ENCRYPTION_MASTER_KEY: MASTER_KEY_V1 });
    invalidateKeyRingCache();

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("challenges.cloudflare.com/turnstile")) {
        return Response.json({ success: true, hostname: CANONICAL_HOST, action: "setup" });
      }
      if (url.startsWith("https://hooks.partner.example/")) {
        const hdrs: Record<string, string> = {};
        if (init?.headers) {
          new Headers(init.headers).forEach((v, k) => {
            hdrs[k.toLowerCase()] = v;
          });
        }
        // Validate workerd accepts the exact RequestInit (e.g. rejects unsupported `redirect: "error"`!)
        new Request(url, init);
        webhookRequests.push({
          url,
          headers: hdrs,
          body: typeof init?.body === "string" ? init.body : "",
          redirect: init?.redirect,
        });
        if (url.includes("/redirect-trap")) {
          return new Response(null, { status: 302, headers: { Location: "https://127.0.0.1/internal" } });
        }
        return new Response(JSON.stringify({ received: true }), { status: 200 });
      }
      throw new Error(`Unexpected outbound fetch in Commit 9 test: ${url}`);
    });

    try {
      // 1. Setup Wizard: domain -> recovery kit -> TOTP -> complete
      expect(
        (
          await apiReq(
            "POST",
            "/api/setup/domain",
            {
              setupToken: SETUP_TOKEN,
              canonicalDomain: CANONICAL_HOST,
              firmName: "Summit CRE Partners",
              senderEmail: "ops@creinvestor.app",
              senderName: "Summit CRE Ops",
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
          { setupToken: SETUP_TOKEN, adminEmail: "admin@summitcre.example" },
          { envOverride: testEnv }
        )
      ).json()) as { secretBase32: string };

      const totpCode = (offset = 0) =>
        generateTotpCodeForStep(initTotp.secretBase32, Math.floor(Date.now() / 30_000) + offset);
      const completeRes = await apiReq(
        "POST",
        "/api/setup/complete",
        {
          setupToken: SETUP_TOKEN,
          adminEmail: "admin@summitcre.example",
          adminFullName: "Admin Lead",
          adminPassword: "VeryStrongPassword!2026#",
          totpCode: await totpCode(0),
          turnstileToken: "ts-setup-ok",
        },
        { envOverride: testEnv }
      );
      expect(completeRes.status).toBe(201);
      let authedCookie = extractCookie(completeRes);

      const stepUp = async () => {
        const res = await apiReq(
          "POST",
          "/api/auth/step-up/verify",
          { method: "totp", code: await totpCode(1) },
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(res.status).toBe(200);
        if (res.headers.get("Set-Cookie")) {
          authedCookie = extractCookie(res);
        }
      };
      await stepUp();

      // 2. Register Signed Webhook (and test SSRF blocks first!)
      for (const badUrl of [
        "http://hooks.partner.example/cre",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest",
        "https://internal.local/hook",
        "https://hooks.partner.example:8443/hook",
      ]) {
        const badWh = await apiReq(
          "POST",
          "/api/webhooks",
          { name: "Bad", targetUrl: badUrl, events: ["contact.created"] },
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(badWh.status).toBe(400);
      }

      const whRes = await apiReq(
        "POST",
        "/api/webhooks",
        {
          name: "Partner CRM Sync",
          targetUrl: "https://hooks.partner.example/creinvestor",
          events: [
            "contact.created",
            "waterfall.finalized",
            "capital_call.issued",
            "distribution.executed",
          ],
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(whRes.status).toBe(201);
      const whData = (await whRes.json()) as { id: string; signingSecret: string };
      expect(whData.signingSecret.startsWith("whsec_")).toBe(true);

      // Test ping webhook & verify exact HMAC-SHA256 signature + workerd-valid `redirect: "manual"`
      const pingRes = await apiReq(
        "POST",
        `/api/webhooks/${whData.id}/test`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(pingRes.status).toBe(200);
      expect(webhookRequests.length).toBe(1);
      const pingReq = webhookRequests[0]!;
      expect(pingReq.redirect).toBe("manual");
      expect(pingReq.headers["x-creinvestor-event"]).toBe("webhook.test");

      // Verify a 302 redirect response from a target is NOT followed and is recorded as failed!
      const redirWhRes = await apiReq(
        "POST",
        "/api/webhooks",
        {
          name: "Redirect Trap",
          targetUrl: "https://hooks.partner.example/redirect-trap",
          events: ["contact.created"],
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(redirWhRes.status).toBe(201);
      const redirWhId = ((await redirWhRes.json()) as { id: string }).id;
      const redirPing = await apiReq(
        "POST",
        `/api/webhooks/${redirWhId}/test`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(redirPing.status).toBe(200);
      const redirOutcome = (await redirPing.json()) as { outcome: { status: string; httpStatus: number } };
      expect(redirOutcome.outcome.status).toBe("failed");
      expect(redirOutcome.outcome.httpStatus).toBe(302);
      // Clean up trap webhook so subsequent contact creations don't double-count
      expect(
        (await apiReq("DELETE", `/api/webhooks/${redirWhId}`, null, { cookie: authedCookie, envOverride: testEnv })).status
      ).toBe(200);
      const sigMatch = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(pingReq.headers["x-creinvestor-signature"] ?? "");
      expect(sigMatch).not.toBeNull();
      const expectedPingSig = await signWebhookPayload(whData.signingSecret, Number(sigMatch![1]), pingReq.body);
      expect(sigMatch![2]).toBe(expectedPingSig);

      // 3. Create Offering, 2 Classes, 4 Contacts/Profiles/Holdings for Waterfall, Capital Call & Payout Fraud Tests
      const offRes = await apiReq(
        "POST",
        "/api/ledger/offerings",
        {
          name: "=Summit Industrial Fund I", // formula prefix to verify CPA CSV formula neutralization!
          slug: "summit-industrial-fund-1",
          assetType: "industrial",
          location: "Dallas, TX",
          offeringRule: "506b",
          status: "open",
          targetRaiseCents: 100_000_000,
          minimumInvestmentCents: 5_000_000,
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(offRes.status).toBe(201);
      const offeringId = ((await offRes.json()) as { id: string }).id;

      const createContactProfileHolding = async (opts: {
        first: string;
        email: string;
        profileName: string;
        tin: string;
        pref: "ach" | "check";
        committedCents: number;
        fundedCents: number;
      }) => {
        const cRes = await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: opts.first, lastName: "Investor", email: opts.email, status: "active_investor" },
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(cRes.status).toBe(201);
        const contactId = ((await cRes.json()) as { id: string }).id;

        const pRes = await apiReq(
          "POST",
          `/api/crm/contacts/${contactId}/profiles`,
          {
            profileName: opts.profileName,
            legalName: opts.profileName,
            entityType: "llc",
            distributionPreference: opts.pref,
            addressLine1: "100 Main St",
            city: "Dallas",
            state: "TX",
            postalCode: "75201",
          },
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(pRes.status).toBe(201);
        const profileId = ((await pRes.json()) as { id: string }).id;

        const tinRes = await apiReq(
          "PUT",
          `/api/crm/profiles/${profileId}/tax-id`,
          { taxId: opts.tin, taxIdType: "ein" },
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(tinRes.status).toBe(200);

        const hRes = await apiReq(
          "POST",
          "/api/ledger/holdings",
          {
            offeringId,
            profileId,
            committedCents: opts.committedCents,
            status: "active",
          },
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(hRes.status).toBe(201);
        const holdingId = ((await hRes.json()) as { id: string }).id;

        if (opts.fundedCents > 0) {
          const txRes = await apiReq(
            "POST",
            "/api/ledger/transactions",
            {
              holdingId,
              txType: "contribution",
              amountCents: opts.fundedCents,
              effectiveDate: "2025-01-01",
              status: "posted",
              applyToFunded: true,
            },
            { cookie: authedCookie, envOverride: testEnv }
          );
          expect(txRes.status).toBe(201);
        }
        return { contactId, profileId, holdingId };
      };

      // Profile A: ACH with UNVERIFIED bank account
      const invA = await createContactProfileHolding({
        first: "Unverified",
        email: "unverified@lp.example",
        profileName: "=Alpha Unverified LLC",
        tin: "12-3456789",
        pref: "ach",
        committedCents: 20_000_000,
        fundedCents: 10_000_000,
      });
      // Profile B: ACH with VERIFIED bank account STILL inside 72h cooling-off
      const invB = await createContactProfileHolding({
        first: "Cooling",
        email: "cooling@lp.example",
        profileName: "Beta Cooling LLC",
        tin: "23-4567890",
        pref: "ach",
        committedCents: 20_000_000,
        fundedCents: 10_000_000,
      });
      // Profile C: Check preference whose mailing address is STILL inside cooling-off
      const invC = await createContactProfileHolding({
        first: "CheckHold",
        email: "checkhold@lp.example",
        profileName: "Gamma Check LLC",
        tin: "34-5678901",
        pref: "check",
        committedCents: 20_000_000,
        fundedCents: 10_000_000,
      });
      // Profile D: ACH with VERIFIED bank account AND EXPIRED cooling-off (ELIGIBLE!)
      const invD = await createContactProfileHolding({
        first: "Eligible",
        email: "eligible@lp.example",
        profileName: "Delta Eligible LLC",
        tin: "45-6789012",
        pref: "ach",
        committedCents: 20_000_000,
        fundedCents: 10_000_000,
      });

      // Verify `contact.created` webhooks fired WITHOUT any TIN or email PII!
      const contactWebhooks = webhookRequests.filter((w) => w.headers["x-creinvestor-event"] === "contact.created");
      expect(contactWebhooks.length).toBe(4);
      for (const cw of contactWebhooks) {
        expect(cw.body).not.toContain("12-3456789");
        expect(cw.body).not.toContain("@lp.example");
      }

      // Set up bank accounts & address cooling-off states
      const bankA = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: invA.profileId,
          bankName: "First Republic",
          accountHolderName: "Alpha Unverified LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "111122223333",
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(bankA.status).toBe(201);
      const bankAId = ((await bankA.json()) as { id: string }).id;

      const bankB = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: invB.profileId,
          bankName: "Chase Commercial",
          accountHolderName: "Beta Cooling LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "222233334444",
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(bankB.status).toBe(201);
      const bankBId = ((await bankB.json()) as { id: string }).id;

      const bankD = await apiReq(
        "POST",
        "/api/bank-accounts",
        {
          profileId: invD.profileId,
          bankName: "Bank of America",
          accountHolderName: "Delta Eligible LLC",
          accountType: "checking",
          routingNumber: "021000021",
          accountNumber: "444455556666",
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(bankD.status).toBe(201);
      const bankDId = ((await bankD.json()) as { id: string }).id;

      // Mark Profile C's mailing address in active cooling-off (via CRM PATCH with step-up!)
      const patchC = await apiReq(
        "PATCH",
        `/api/crm/profiles/${invC.profileId}`,
        { addressLine1: "999 New Payout Blvd" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(patchC.status).toBe(200);

      // Simulate Bank B verified (cooling-off still in future) and Bank D verified + cooling-off expired
      const pastIso = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
      const futureIso = new Date(Date.now() + 72 * 3600 * 1000).toISOString();
      await env.DB.batch([
        env.DB
          .prepare("UPDATE bank_accounts SET verified_at = ?1, cooling_off_until = ?2 WHERE id = ?3")
          .bind(pastIso, futureIso, bankBId),
        env.DB
          .prepare("UPDATE bank_accounts SET verified_at = ?1, cooling_off_until = ?2 WHERE id = ?3")
          .bind(pastIso, pastIso, bankDId),
      ]);

      // 4. Versioned Waterfalls (v1 effective 2025-01-01, v2 effective 2027-01-01)
      const m1Res = await apiReq(
        "POST",
        "/api/waterfalls/models",
        {
          offeringId,
          effectiveFrom: "2025-01-01",
          mode: "european",
          dayCount: "30_360",
          compounding: "simple",
          tiers: [
            { type: "preferred_return", rateBps: 800, label: "8% Pref" },
            { type: "return_of_capital", label: "ROC" },
            { type: "residual_split", lpShareBps: 8_000, gpShareBps: 2_000, label: "80/20 Residual" },
          ],
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(m1Res.status).toBe(201);
      const m1 = (await m1Res.json()) as { id: string; version: number };
      expect(m1.version).toBe(1);

      const m2Res = await apiReq(
        "POST",
        "/api/waterfalls/models",
        {
          offeringId,
          effectiveFrom: "2027-01-01",
          mode: "european",
          dayCount: "30_360",
          compounding: "simple",
          tiers: [
            { type: "preferred_return", rateBps: 1_000, label: "10% Pref" },
            { type: "return_of_capital", label: "ROC" },
            {
              type: "residual_split",
              lpShareBps: 7_000,
              gpShareBps: 3_000,
              gpSplits: [
                { label: "Lead Sponsor", shareBps: 6_000 },
                { label: "Co-GP JV", shareBps: 4_000 },
              ],
              label: "70/30 Residual",
            },
          ],
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(m2Res.status).toBe(201);
      const m2 = (await m2Res.json()) as { id: string; version: number };
      expect(m2.version).toBe(2);

      // Run as-of 2026-01-01 -> auto-picks v1!
      const run1Res = await apiReq(
        "POST",
        "/api/waterfalls/runs",
        { offeringId, asOfDate: "2026-01-01", distributableCents: 4_000_000 },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(run1Res.status).toBe(201);
      const run1 = (await run1Res.json()) as { id: string; modelVersion: number; totalLpCents: number; totalGpCents: number };
      expect(run1.modelVersion).toBe(1);
      expect(run1.totalLpCents + run1.totalGpCents).toBe(4_000_000);

      // Run as-of 2027-06-30 -> auto-picks v2!
      const run2Res = await apiReq(
        "POST",
        "/api/waterfalls/runs",
        { offeringId, asOfDate: "2027-06-30", distributableCents: 4_000_000 },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(run2Res.status).toBe(201);
      const run2 = (await run2Res.json()) as { id: string; modelVersion: number };
      expect(run2.modelVersion).toBe(2);

      // Creating a distribution batch from a DRAFT run must fail (400)
      const draftBatchRes = await apiReq(
        "POST",
        "/api/distributions/batches",
        { offeringId, waterfallRunId: run2.id, effectiveDate: "2027-06-30" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(draftBatchRes.status).toBe(400);

      // Finalize run2 immutably (step_up_sponsor_admin)
      const finRes = await apiReq(
        "POST",
        `/api/waterfalls/runs/${run2.id}/finalize`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(finRes.status).toBe(200);
      // Second finalize must return 409 immutable!
      const finAgain = await apiReq(
        "POST",
        `/api/waterfalls/runs/${run2.id}/finalize`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(finAgain.status).toBe(409);

      // CPA CSV export neutralizes leading `=` formulas
      const csvRes = await apiReq(
        "GET",
        `/api/waterfalls/runs/${run2.id}/export.csv`,
        null,
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(csvRes.status).toBe(200);
      const csvText = await csvRes.text();
      expect(csvText).toContain("'=Summit Industrial Fund I");
      expect(csvText).toContain("'=Alpha Unverified LLC");

      // 5. Capital Calls: Pro-rata unfunded commitment + funding -> posts contribution & updates holding
      // Total unfunded across 4 holdings = 4 * $100,000 = $400,000 (40_000_000 cents)
      const overCall = await apiReq(
        "POST",
        "/api/capital-calls",
        {
          offeringId,
          title: "Over Call",
          callDate: "2026-02-01",
          dueDate: "2026-02-15",
          totalCalledCents: 50_000_000,
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(overCall.status).toBe(400);

      const callRes = await apiReq(
        "POST",
        "/api/capital-calls",
        {
          offeringId,
          title: "Capital Call #1",
          callDate: "2026-02-01",
          dueDate: "2026-02-15",
          totalCalledCents: 8_000_000, // $20,000 per holding
        },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(callRes.status).toBe(201);
      const callBody = (await callRes.json()) as {
        id: string;
        items: Array<{ id: string; holdingId: string; calledCents: number }>;
      };
      expect(callBody.items.length).toBe(4);
      expect(callBody.items.every((it) => it.calledCents === 2_000_000)).toBe(true);

      // Partial fund item 0 ($5k), reject over-fund ($20k), then finish funding ($15k)
      const firstItem = callBody.items[0]!;
      const partFund = await apiReq(
        "POST",
        `/api/capital-calls/${callBody.id}/items/${firstItem.id}/fund`,
        { amountCents: 500_000, effectiveDate: "2026-02-10" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(partFund.status).toBe(200);

      const overFund = await apiReq(
        "POST",
        `/api/capital-calls/${callBody.id}/items/${firstItem.id}/fund`,
        { amountCents: 2_000_000, effectiveDate: "2026-02-11" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(overFund.status).toBe(400);

      const finishFund = await apiReq(
        "POST",
        `/api/capital-calls/${callBody.id}/items/${firstItem.id}/fund`,
        { amountCents: 1_500_000, effectiveDate: "2026-02-12" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(finishFund.status).toBe(200);
      const holdingFundedRow = await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1")
        .bind(firstItem.holdingId)
        .first<{ funded_cents: number }>();
      expect(holdingFundedRow?.funded_cents).toBe(12_000_000);

      // 6. Distribution Batch Execution with Commit 7 Fraud Control Enforcement!
      const batchCreateRes = await apiReq(
        "POST",
        "/api/distributions/batches",
        { offeringId, waterfallRunId: run2.id, effectiveDate: "2027-06-30" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(batchCreateRes.status).toBe(201);
      const batchId = ((await batchCreateRes.json()) as { id: string }).id;

      // Duplicate batch for same finalized run returns 409
      const dupBatch = await apiReq(
        "POST",
        "/api/distributions/batches",
        { offeringId, waterfallRunId: run2.id, effectiveDate: "2027-06-30" },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(dupBatch.status).toBe(409);

      // Execute batch -> Holding D released; Holdings A, B, C MUST be `held_fraud_control`!
      const execRes = await apiReq(
        "POST",
        `/api/distributions/batches/${batchId}/execute`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(execRes.status).toBe(200);
      const execBody = (await execRes.json()) as {
        releasedCents: number;
        heldCents: number;
        releasedCount: number;
        heldCount: number;
      };
      expect(execBody.releasedCount).toBe(1);
      expect(execBody.heldCount).toBe(3);
      expect(execBody.releasedCents).toBe(1_000_000);
      expect(execBody.heldCents).toBe(3_000_000);

      // Second execution must fail 409
      const execAgain = await apiReq(
        "POST",
        `/api/distributions/batches/${batchId}/execute`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(execAgain.status).toBe(409);

      const batchDetail = (await (
        await apiReq("GET", `/api/distributions/batches/${batchId}`, null, {
          cookie: authedCookie,
          envOverride: testEnv,
        })
      ).json()) as {
        items: Array<{
          id: string;
          profile_id: string;
          status: string;
          hold_reason: string | null;
          transaction_id: string | null;
        }>;
      };
      const itemA = batchDetail.items.find((i) => i.profile_id === invA.profileId)!;
      const itemB = batchDetail.items.find((i) => i.profile_id === invB.profileId)!;
      const itemC = batchDetail.items.find((i) => i.profile_id === invC.profileId)!;
      const itemD = batchDetail.items.find((i) => i.profile_id === invD.profileId)!;

      expect(itemD.status).toBe("released");
      expect(itemD.transaction_id).toBeTruthy();
      expect(itemA.status).toBe("held_fraud_control");
      expect(itemA.hold_reason).toContain("verification");
      expect(itemA.transaction_id).toBeNull();
      expect(itemB.status).toBe("held_fraud_control");
      expect(itemB.hold_reason).toContain("cooling-off");
      expect(itemB.transaction_id).toBeNull();
      expect(itemC.status).toBe("held_fraud_control");
      expect(itemC.hold_reason).toContain("cooling-off");
      expect(itemC.transaction_id).toBeNull();

      // Releasing ANY of A, B, or C while fraud holds remain active MUST return 409 PAYOUT_FRAUD_HOLD!
      for (const heldItem of [itemA, itemB, itemC]) {
        const blockedRelease = await apiReq(
          "POST",
          `/api/distributions/batches/${batchId}/items/${heldItem.id}/release`,
          {},
          { cookie: authedCookie, envOverride: testEnv }
        );
        expect(blockedRelease.status).toBe(409);
        const body = (await blockedRelease.json()) as { code: string };
        expect(body.code).toBe("PAYOUT_FRAUD_HOLD");
      }

      // Now clear Bank A (verified + cooling-off expired) -> release succeeds 200 and posts ledger tx!
      await env.DB.prepare(
        "UPDATE bank_accounts SET verified_at = ?1, cooling_off_until = ?1 WHERE id = ?2"
      )
        .bind(pastIso, bankAId)
        .run();

      const releaseA = await apiReq(
        "POST",
        `/api/distributions/batches/${batchId}/items/${itemA.id}/release`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(releaseA.status).toBe(200);
      const releaseABody = (await releaseA.json()) as { transactionId: string };
      expect(releaseABody.transactionId).toBeTruthy();

      // Second release of A fails 409
      const releaseAAgain = await apiReq(
        "POST",
        `/api/distributions/batches/${batchId}/items/${itemA.id}/release`,
        {},
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(releaseAAgain.status).toBe(409);

      // 7. Scoped Read-Only OAuth 2.1 PKCE MCP Server (RFC 9728 + RFC 8414 + S256)
      const metaScopedRes = await apiReq("GET", "/.well-known/oauth-protected-resource/api/mcp", null, {
        envOverride: testEnv,
      });
      expect(metaScopedRes.status).toBe(200);
      const meta = (await metaScopedRes.json()) as {
        resource: string;
        authorization_servers: string[];
        scopes_supported: string[];
      };
      expect(meta.resource).toBe(`${ORIGIN}/api/mcp`);
      expect(meta.authorization_servers).toEqual([ORIGIN]);
      expect(meta.scopes_supported).toContain("read:offerings");

      const asMetaRes = await apiReq("GET", "/.well-known/oauth-authorization-server", null, {
        envOverride: testEnv,
      });
      expect(asMetaRes.status).toBe(200);
      const asMeta = (await asMetaRes.json()) as {
        issuer: string;
        authorization_endpoint: string;
        token_endpoint: string;
        code_challenge_methods_supported: string[];
      };
      expect(asMeta.issuer).toBe(ORIGIN);
      expect(asMeta.authorization_endpoint).toBe(`${ORIGIN}/api/oauth/authorize`);
      expect(asMeta.token_endpoint).toBe(`${ORIGIN}/api/oauth/token`);
      expect(asMeta.code_challenge_methods_supported).toEqual(["S256"]);

      // Browser OAuth 2.1 Authorization Code + PKCE (S256) flow via GET + POST /api/oauth/authorize!
      const pkceVerifier = "creinvestor_pkce_verifier_2026_abcdefghijklmnopqrstuvwxyz_012345";
      const pkceDigest = await crypto.subtle.digest(
        "SHA-256",
        utf8Encode(pkceVerifier) as unknown as BufferSource
      );
      const pkceChallenge = encodeBase64(new Uint8Array(pkceDigest))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");

      const authorizeGet = await apiReq(
        "GET",
        `/api/oauth/authorize?response_type=code&client_id=claude-desktop-test&redirect_uri=${encodeURIComponent(
          "http://127.0.0.1:8787/callback"
        )}&scope=read%3Aofferings&code_challenge=${encodeURIComponent(
          pkceChallenge
        )}&code_challenge_method=S256&state=xyz123`,
        null,
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(authorizeGet.status).toBe(200);
      expect(authorizeGet.headers.get("Content-Security-Policy")).toContain(
        "form-action 'self' http://127.0.0.1:8787"
      );
      const consentHtml = await authorizeGet.text();
      expect(consentHtml).toContain("Approve Read-Only Access");
      expect(consentHtml).toContain("http://127.0.0.1:8787");

      // Submit consent as real browser `multipart/form-data`!
      const consentForm = new FormData();
      consentForm.set("client_id", "claude-desktop-test");
      consentForm.set("redirect_uri", "http://127.0.0.1:8787/callback");
      consentForm.set("scope", "read:offerings");
      consentForm.set("code_challenge", pkceChallenge);
      consentForm.set("code_challenge_method", "S256");
      consentForm.set("state", "xyz123");
      consentForm.set("decision", "approve");

      const authorizePost = await apiReq("POST", "/api/oauth/authorize", consentForm, {
        cookie: authedCookie,
        envOverride: testEnv,
      });
      expect(authorizePost.status).toBe(302);
      const redirLocation = new URL(authorizePost.headers.get("Location")!);
      expect(redirLocation.searchParams.get("state")).toBe("xyz123");
      const authCode = redirLocation.searchParams.get("code")!;
      expect(authCode.startsWith("cre_code_")).toBe(true);

      // Wrong PKCE verifier must be rejected (400)
      const badPkce = await apiReq(
        "POST",
        "/api/oauth/token",
        {
          grant_type: "authorization_code",
          code: authCode,
          redirect_uri: "http://127.0.0.1:8787/callback",
          client_id: "claude-desktop-test",
          code_verifier: "wrong_verifier_01234567890123456789012345678901234567890",
        },
        { omitOrigin: true, envOverride: testEnv }
      );
      expect(badPkce.status).toBe(400);

      // Valid PKCE verifier exchanges code for Bearer token (200)
      const pkceTokenRes = await apiReq(
        "POST",
        "/api/oauth/token",
        {
          grant_type: "authorization_code",
          code: authCode,
          redirect_uri: "http://127.0.0.1:8787/callback",
          client_id: "claude-desktop-test",
          code_verifier: pkceVerifier,
        },
        { omitOrigin: true, envOverride: testEnv }
      );
      expect(pkceTokenRes.status).toBe(200);
      const pkceTokenData = (await pkceTokenRes.json()) as { access_token: string; token_type: string };
      expect(pkceTokenData.token_type).toBe("Bearer");

      // Replaying consumed auth code must fail (400)
      const replayCode = await apiReq(
        "POST",
        "/api/oauth/token",
        {
          grant_type: "authorization_code",
          code: authCode,
          redirect_uri: "http://127.0.0.1:8787/callback",
          client_id: "claude-desktop-test",
          code_verifier: pkceVerifier,
        },
        { omitOrigin: true, envOverride: testEnv }
      );
      expect(replayCode.status).toBe(400);

      // PKCE-issued token works for `notifications/initialized` (202) and `ping` (200 {})!
      const notifRes = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", method: "notifications/initialized" },
        { omitOrigin: true, authorization: `Bearer ${pkceTokenData.access_token}`, envOverride: testEnv }
      );
      expect(notifRes.status).toBe(202);
      const mcpPing = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 99, method: "ping" },
        { omitOrigin: true, authorization: `Bearer ${pkceTokenData.access_token}`, envOverride: testEnv }
      );
      expect(mcpPing.status).toBe(200);

      // Issue direct scoped Bearer token with ONLY read:offerings + read:crm_summary
      const tokRes = await apiReq(
        "POST",
        "/api/admin/mcp/tokens",
        { name: "Analyst Read-Only", scopes: ["read:offerings", "read:crm_summary"], expiresInDays: 30 },
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(tokRes.status).toBe(201);
      const tokBody = (await tokRes.json()) as { id: string; token: string };
      expect(tokBody.token.startsWith("cre_mcp_")).toBe(true);

      // Reject missing Authorization header with RFC 9728 resource_metadata hint
      const noAuthMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 1, method: "initialize" },
        { omitOrigin: true, envOverride: testEnv }
      );
      expect(noAuthMcp.status).toBe(401);
      expect(noAuthMcp.headers.get("WWW-Authenticate")).toContain(
        `resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/api/mcp"`
      );

      // Reject browser Cookie authentication even if Bearer token is also sent
      const cookieMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 1, method: "initialize" },
        { cookie: authedCookie, authorization: `Bearer ${tokBody.token}`, envOverride: testEnv }
      );
      expect(cookieMcp.status).toBe(401);

      // Valid Bearer without Origin header (non-browser MCP client!) works
      const initMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 1, method: "initialize" },
        { omitOrigin: true, authorization: `Bearer ${tokBody.token}`, envOverride: testEnv }
      );
      expect(initMcp.status).toBe(200);

      // tools/list returns ONLY the 2 granted tools
      const listMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
        { omitOrigin: true, authorization: `Bearer ${tokBody.token}`, envOverride: testEnv }
      );
      expect(listMcp.status).toBe(200);
      const listBody = (await listMcp.json()) as { result: { tools: Array<{ name: string }> } };
      expect(listBody.result.tools.map((t) => t.name).sort()).toEqual([
        "get_crm_summary",
        "list_offerings",
      ]);

      // Call granted `get_crm_summary` -> strictly aggregate, ZERO TINs, bank numbers, or emails!
      const crmMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get_crm_summary" } },
        { omitOrigin: true, authorization: `Bearer ${tokBody.token}`, envOverride: testEnv }
      );
      expect(crmMcp.status).toBe(200);
      const crmMcpText = await crmMcp.text();
      expect(crmMcpText).toContain("active_investor");
      expect(crmMcpText).not.toContain("12-3456789");
      expect(crmMcpText).not.toContain("111122223333");
      expect(crmMcpText).not.toContain("unverified@lp.example");

      // Call UNGRANTED `get_ledger_summary` -> 403 insufficient scope!
      const forbiddenMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "get_ledger_summary" } },
        { omitOrigin: true, authorization: `Bearer ${tokBody.token}`, envOverride: testEnv }
      );
      expect(forbiddenMcp.status).toBe(403);

      // Revoke token -> immediate 401!
      const revokeRes = await apiReq(
        "DELETE",
        `/api/admin/mcp/tokens/${tokBody.id}`,
        null,
        { cookie: authedCookie, envOverride: testEnv }
      );
      expect(revokeRes.status).toBe(200);
      const revokedMcp = await apiReq(
        "POST",
        "/api/mcp",
        { jsonrpc: "2.0", id: 5, method: "tools/list" },
        { omitOrigin: true, authorization: `Bearer ${tokBody.token}`, envOverride: testEnv }
      );
      expect(revokedMcp.status).toBe(401);

      // 8. Key Rotation v1 -> v2 re-encrypts `webhooks.signing_secret_enc` and keeps HMAC signing valid!
      const dualEnv: Partial<typeof env> = {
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
            { cookie: authedCookie, envOverride: dualEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (await apiReq("POST", "/api/admin/security/key-rotation/activate", {}, { cookie: authedCookie, envOverride: dualEnv })).status
      ).toBe(200);

      for (let i = 0; i < 10; i++) {
        const reRes = await apiReq(
          "POST",
          "/api/admin/security/key-rotation/reencrypt",
          { batchSize: 50 },
          { cookie: authedCookie, envOverride: dualEnv }
        );
        expect(reRes.status).toBe(200);
        const reBody = (await reRes.json()) as { remainingRows: number };
        if (reBody.remainingRows === 0) break;
      }

      const finRot = await apiReq(
        "POST",
        "/api/admin/security/key-rotation/finalize",
        {},
        { cookie: authedCookie, envOverride: dualEnv }
      );
      expect(finRot.status).toBe(200);

      // Switch to V2-only (drop V1 completely!) and verify webhook still signs with the exact original signingSecret!
      const v2OnlyEnv: Partial<typeof env> = {
        ...testEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      };
      await setAuditSequencerSecrets({
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      });
      invalidateKeyRingCache();

      const beforeCount = webhookRequests.length;
      const postRotPing = await apiReq(
        "POST",
        `/api/webhooks/${whData.id}/test`,
        {},
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(postRotPing.status).toBe(200);
      expect(webhookRequests.length).toBe(beforeCount + 1);
      const lastHook = webhookRequests[webhookRequests.length - 1]!;
      const postRotSig = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(
        lastHook.headers["x-creinvestor-signature"] ?? ""
      );
      expect(postRotSig).not.toBeNull();
      expect(postRotSig![2]).toBe(
        await signWebhookPayload(whData.signingSecret, Number(postRotSig![1]), lastHook.body)
      );

      // Verify delivery log recorded all webhook events
      const delRes = await apiReq(
        "GET",
        `/api/webhooks/${whData.id}/deliveries`,
        null,
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(delRes.status).toBe(200);
      const delBody = (await delRes.json()) as { deliveries: Array<{ event_type: string; status: string }> };
      const eventTypes = new Set(delBody.deliveries.map((d) => d.event_type));
      expect(eventTypes.has("webhook.test")).toBe(true);
      expect(eventTypes.has("contact.created")).toBe(true);
      expect(eventTypes.has("waterfall.finalized")).toBe(true);
      expect(eventTypes.has("capital_call.issued")).toBe(true);
      expect(eventTypes.has("distribution.executed")).toBe(true);

      // 9. Regression tests for B1 (no double ROC subtraction), B2 (multi-period ROC tx_type + prior GP promote + held items),
      //    S1 (open capital calls cap commitment), S2 (waitUntil async webhook), Nit #4 (DB trigger), Nit #5 (future modelId), Nit #9 (callDate)!

      // Nit #4: Direct SQL UPDATE/DELETE on finalized waterfall_runs MUST be aborted by SQLite trigger!
      await expect(
        env.DB.prepare("UPDATE waterfall_runs SET status = 'draft' WHERE id = ?1").bind(run2.id).run()
      ).rejects.toThrow(/immutable/i);

      // Nit #5: Explicit future waterfallModelId (m2 effective 2027-01-01) run as-of 2026-06-01 must fail 400!
      const futureModelRun = await apiReq(
        "POST",
        "/api/waterfalls/runs",
        { offeringId, waterfallModelId: m2.id, asOfDate: "2026-06-01", distributableCents: 1_000_000 },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(futureModelRun.status).toBe(400);

      // S2: Verify `executionCtx.waitUntil` schedules webhooks asynchronously without stalling HTTP response!
      const waitPromises: Promise<unknown>[] = [];
      const mockCtx = {
        waitUntil: (p: Promise<unknown>) => {
          waitPromises.push(p);
        },
        passThroughOnException: () => {},
      } as unknown as ExecutionContext;
      const asyncContact = await apiReq(
        "POST",
        "/api/crm/contacts",
        { firstName: "Async", lastName: "Hook", email: "asynchook@lp.example", status: "lead" },
        { cookie: authedCookie, envOverride: v2OnlyEnv, ctx: mockCtx }
      );
      expect(asyncContact.status).toBe(201);
      expect(waitPromises.length).toBeGreaterThan(0);
      await Promise.all(waitPromises);

      // B1 & B2 Multi-Period Dedicated Offering:
      // 1 LP contributes $1,000,000 on 2025-01-01.
      const mpOffRes = await apiReq(
        "POST",
        "/api/ledger/offerings",
        {
          name: "Multi-Period Waterfall Test Fund",
          slug: "multi-period-wf-fund",
          assetType: "multifamily",
          location: "Austin, TX",
          offeringRule: "506b",
          status: "open",
          targetRaiseCents: 100_000_000,
          minimumInvestmentCents: 10_000_000,
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpOffRes.status).toBe(201);
      const mpOffId = ((await mpOffRes.json()) as { id: string }).id;

      // Single holding using Profile D (verified & post-cooling-off bank account)
      const mpHoldRes = await apiReq(
        "POST",
        "/api/ledger/holdings",
        { offeringId: mpOffId, profileId: invD.profileId, committedCents: 100_000_000, status: "active" },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpHoldRes.status).toBe(201);
      const mpHoldId = ((await mpHoldRes.json()) as { id: string }).id;

      // S1: Issue Call #1 for 60% ($600k), then attempt Call #2 for 50% ($500k) -> MUST fail 400 because open Call #1 already reserves $600k!
      const mpCall1 = await apiReq(
        "POST",
        "/api/capital-calls",
        {
          offeringId: mpOffId,
          title: "MP Call 1",
          callDate: "2025-01-01",
          dueDate: "2025-01-15",
          totalCalledCents: 60_000_000,
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpCall1.status).toBe(201);
      const mpCall1Body = (await mpCall1.json()) as { id: string; items: Array<{ id: string }> };

      const mpOverCall2 = await apiReq(
        "POST",
        "/api/capital-calls",
        {
          offeringId: mpOffId,
          title: "MP Over Call 2",
          callDate: "2025-01-02",
          dueDate: "2025-01-15",
          totalCalledCents: 50_000_000,
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpOverCall2.status).toBe(400);

      // Nit #9: Funding date before callDate must be rejected (400)
      const earlyFund = await apiReq(
        "POST",
        `/api/capital-calls/${mpCall1Body.id}/items/${mpCall1Body.items[0]!.id}/fund`,
        { amountCents: 60_000_000, effectiveDate: "2024-12-31" },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(earlyFund.status).toBe(400);

      // Fund Call #1 ($600k) + Call #2 ($400k) on 2025-01-01 -> total $1,000,000 contributed!
      expect(
        (
          await apiReq(
            "POST",
            `/api/capital-calls/${mpCall1Body.id}/items/${mpCall1Body.items[0]!.id}/fund`,
            { amountCents: 60_000_000, effectiveDate: "2025-01-01" },
            { cookie: authedCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);
      const mpCall2 = await apiReq(
        "POST",
        "/api/capital-calls",
        {
          offeringId: mpOffId,
          title: "MP Call 2",
          callDate: "2025-01-01",
          dueDate: "2025-01-15",
          totalCalledCents: 40_000_000,
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpCall2.status).toBe(201);
      const mpCall2Body = (await mpCall2.json()) as { id: string; items: Array<{ id: string }> };
      expect(
        (
          await apiReq(
            "POST",
            `/api/capital-calls/${mpCall2Body.id}/items/${mpCall2Body.items[0]!.id}/fund`,
            { amountCents: 40_000_000, effectiveDate: "2025-01-01" },
            { cookie: authedCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(200);

      // B1 Check: Post $400k ROC directly -> $600k remains unreturned.
      // Create ROC -> 70/30 model & run $600k distribution -> MUST give ALL $600k to LP ROC and $0 to GP!
      expect(
        (
          await apiReq(
            "POST",
            "/api/ledger/transactions",
            {
              holdingId: mpHoldId,
              txType: "return_of_capital",
              amountCents: 40_000_000,
              effectiveDate: "2025-06-01",
              status: "posted",
              applyToFunded: true,
            },
            { cookie: authedCookie, envOverride: v2OnlyEnv }
          )
        ).status
      ).toBe(201);

      const b1Model = await apiReq(
        "POST",
        "/api/waterfalls/models",
        {
          offeringId: mpOffId,
          effectiveFrom: "2025-01-01",
          mode: "european",
          dayCount: "30_360",
          compounding: "simple",
          tiers: [
            { type: "return_of_capital", label: "ROC" },
            { type: "residual_split", lpShareBps: 7_000, gpShareBps: 3_000, label: "70/30" },
          ],
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(b1Model.status).toBe(201);

      const b1Run = await apiReq(
        "POST",
        "/api/waterfalls/runs",
        { offeringId: mpOffId, asOfDate: "2025-07-01", distributableCents: 60_000_000 },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(b1Run.status).toBe(201);
      const b1RunBody = (await b1Run.json()) as { totalLpCents: number; totalGpCents: number };
      expect(b1RunBody.totalLpCents).toBe(60_000_000);
      expect(b1RunBody.totalGpCents).toBe(0);

      // B2 Multi-Period Full Cycle (Pref -> ROC -> 100% GP Catch-up to 20% -> 80/20 Residual):
      const b2Model = await apiReq(
        "POST",
        "/api/waterfalls/models",
        {
          offeringId: mpOffId,
          effectiveFrom: "2026-01-01",
          mode: "european",
          dayCount: "30_360",
          compounding: "simple",
          tiers: [
            { type: "preferred_return", rateBps: 800, label: "8% Pref" },
            { type: "return_of_capital", label: "ROC" },
            { type: "gp_catch_up", catchUpShareBps: 10_000, targetGpShareBps: 2_000, label: "GP Catch-Up" },
            { type: "residual_split", lpShareBps: 8_000, gpShareBps: 2_000, label: "80/20 Residual" },
          ],
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(b2Model.status).toBe(201);

      // Run 1 on 2026-01-01 distributes $800,000.
      // Because b1Model (2025-01-01) had NO pref and b2Model added 8% starting 2026-01-01, 2025 pref MUST be $0!
      // So $600k ROC + $200k split 80/20 ($160k LP / $40k GP).
      const mpRun1Res = await apiReq(
        "POST",
        "/api/waterfalls/runs",
        { offeringId: mpOffId, asOfDate: "2026-01-01", distributableCents: 80_000_000 },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpRun1Res.status).toBe(201);
      const mpRun1 = (await mpRun1Res.json()) as {
        id: string;
        totalLpCents: number;
        totalGpCents: number;
        tierSummaries: Array<{ tierType: string; allocatedCents: number }>;
      };
      const mpRun1Pref = mpRun1.tierSummaries.find((t) => t.tierType === "preferred_return");
      expect(mpRun1Pref?.allocatedCents).toBe(0);
      expect(mpRun1.totalLpCents).toBe(76_000_000);
      expect(mpRun1.totalGpCents).toBe(4_000_000);

      // Finalize Run 1 -> Create Batch 1 -> Execute Batch 1 (posts BOTH `return_of_capital` AND `distribution` transactions!)
      expect(
        (
          await apiReq("POST", `/api/waterfalls/runs/${mpRun1.id}/finalize`, {}, {
            cookie: authedCookie,
            envOverride: v2OnlyEnv,
          })
        ).status
      ).toBe(200);
      const mpBatch1Res = await apiReq(
        "POST",
        "/api/distributions/batches",
        { offeringId: mpOffId, waterfallRunId: mpRun1.id, effectiveDate: "2026-01-01" },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpBatch1Res.status).toBe(201);
      const mpBatch1Id = ((await mpBatch1Res.json()) as { id: string }).id;
      expect(
        (
          await apiReq("POST", `/api/distributions/batches/${mpBatch1Id}/execute`, {}, {
            cookie: authedCookie,
            envOverride: v2OnlyEnv,
          })
        ).status
      ).toBe(200);

      // Verify Batch 1 posted ROC as `return_of_capital` and holding funded_cents is now 0!
      const mpHoldAfter = await env.DB.prepare("SELECT funded_cents FROM holdings WHERE id = ?1")
        .bind(mpHoldId)
        .first<{ funded_cents: number }>();
      expect(mpHoldAfter?.funded_cents).toBe(0);

      // Should-Fix #3: Even though funded_cents is now 0 after 100% ROC, returned capital CANNOT be re-called!
      const recallAfterRoc = await apiReq(
        "POST",
        "/api/capital-calls",
        {
          offeringId: mpOffId,
          title: "Illegal Re-Call After ROC",
          callDate: "2026-01-02",
          dueDate: "2026-01-16",
          totalCalledCents: 1_000_000,
        },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(recallAfterRoc.status).toBe(400);

      // Run 2 the VERY NEXT DAY (2026-01-02) distributes $100,000!
      // Because ROC is 100% returned AND GP catch-up was already satisfied in Run 1:
      // ROC must be $0, Catch-up must be $0, and split MUST be exact 80/20 ($80,000 LP / $20,000 GP)!
      const mpRun2Res = await apiReq(
        "POST",
        "/api/waterfalls/runs",
        { offeringId: mpOffId, asOfDate: "2026-01-02", distributableCents: 10_000_000 },
        { cookie: authedCookie, envOverride: v2OnlyEnv }
      );
      expect(mpRun2Res.status).toBe(201);
      const mpRun2 = (await mpRun2Res.json()) as {
        totalLpCents: number;
        totalGpCents: number;
        tierSummaries: Array<{ tierType: string; allocatedCents: number }>;
      };
      const rocSummary = mpRun2.tierSummaries.find((t) => t.tierType === "return_of_capital");
      const catchUpSummary = mpRun2.tierSummaries.find((t) => t.tierType === "gp_catch_up");
      expect(rocSummary?.allocatedCents).toBe(0);
      expect(catchUpSummary?.allocatedCents).toBe(0);
      expect(mpRun2.totalLpCents).toBe(8_000_000);
      expect(mpRun2.totalGpCents).toBe(2_000_000);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
