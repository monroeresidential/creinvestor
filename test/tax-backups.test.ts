import { applyD1Migrations, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import {
  containsTinLikeSequence,
  parseK1HintsFromText,
  sanitizeTaxFilename,
} from "@shared/k1-hints";
import { encodeBase64, encodeHex, encryptField } from "@server/crypto";
import type { EmailMessageBuilder, EmailQueueMessage } from "@server/env";
import worker, { app } from "@server/index";
import { invalidateKeyRingCache, resolveKeyRingState } from "@server/security/keyring-runtime";
import { hashPassword } from "@server/security/password";
import { generateTotpCodeForStep, generateTotpSecret } from "@server/security/totp";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 31 + 7) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 19 + 0x22) & 0xff))
);
const CANONICAL_HOST = "tax.creinvestor.app";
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
  options?: { cookie?: string; envOverride?: Partial<typeof env> }
): Promise<Response> {
  const url = path.startsWith("http") ? path : `${ORIGIN}${path}`;
  const headers: Record<string, string> = {
    Origin: new URL(url).origin,
    "Sec-Fetch-Site": "same-origin",
  };
  let reqBody: BodyInit | undefined;
  if (body instanceof FormData) {
    reqBody = body;
  } else if (body !== null) {
    headers["Content-Type"] = "application/json";
    reqBody = JSON.stringify(body);
  }
  if (options?.cookie) {
    headers.Cookie = options.cookie;
  }
  const req = new Request(url, { method, headers, body: reqBody });
  return app.fetch(req, { ...env, ...(options?.envOverride ?? {}) });
}

async function setAuditSequencerSecrets(secrets: {
  ENCRYPTION_MASTER_KEY?: string;
}): Promise<void> {
  const stub = env.AUDIT_SEQUENCER.get(env.AUDIT_SEQUENCER.idFromName("singleton"));
  await runInDurableObject(stub, (instance) => {
    const target = instance as unknown as { env: Record<string, unknown> };
    target.env.ENCRYPTION_MASTER_KEY = secrets.ENCRYPTION_MASTER_KEY;
  });
}

function makeQueueBatch(
  queueName: string,
  deliveryIds: string[]
): {
  batch: MessageBatch<EmailQueueMessage>;
  acked: string[];
  retried: Array<{ id: string; delaySeconds?: number }>;
} {
  const acked: string[] = [];
  const retried: Array<{ id: string; delaySeconds?: number }> = [];
  const messages = deliveryIds.map((deliveryId) => ({
    id: crypto.randomUUID(),
    timestamp: new Date(),
    body: { deliveryId },
    attempts: 1,
    ack: () => acked.push(deliveryId),
    retry: (opts?: { delaySeconds?: number }) =>
      retried.push({ id: deliveryId, delaySeconds: opts?.delaySeconds }),
  }));
  return {
    batch: {
      queue: queueName,
      messages,
      metadata: {} as MessageBatchMetadata,
      ackAll: () => messages.forEach((m) => m.ack()),
      retryAll: () => messages.forEach((m) => m.retry()),
    },
    acked,
    retried,
  };
}

describe("Commit 6: K-1 Tax Center, Strongest-Factor Step-Up, CPA Shares, FMV Letter & Off-Site R2 Backups", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("browser-side K-1 hint parser extracts ONLY last-4 TIN (prioritizing Partner TIN over Partnership EIN), redacts TINs from all hints and filenames", () => {
    // Official IRS Schedule K-1 Box A + Box E label: Partnership EIN (11-2224321) appears BEFORE Partner EIN (84-1238842):
    // Partner's 8842 MUST win, and full legal names MUST be preserved without greedy truncation!
    const sample1 = parseK1HintsFromText(
      "Schedule K-1 (Form 1065) 2025 A Partnership's employer identification number 11-2224321 B Partnership's name, address, city, state, and ZIP code Riverfront Apartments LP E Partner's SSN or TIN (Do not use TIN of a disregarded entity. See instructions.) 84-1238842 F Partner's name, address, city, state, and ZIP code Riverview Holdings LLC 84-1238842 100 Main St",
      "k1_upload.pdf"
    );
    expect(sample1.taxIdLast4).toBe("8842");
    expect(sample1.taxYearHint).toBe(2025);
    expect(sample1.entityNameHint).toContain("Riverview Holdings LLC");
    expect(sample1.entityNameHint).not.toContain("84-1238842");
    expect(containsTinLikeSequence(sample1.entityNameHint)).toBe(false);
    expect(sample1.offeringNameHint).toBe("Riverfront Apartments LP");
    expect(containsTinLikeSequence(sample1.offeringNameHint)).toBe(false);

    // B1: Filenames & hints with underscores, dots, Unicode en-dashes, spaced hyphens, numeric dot-tails, and reassembly traps MUST ALL be redacted!
    for (const trickyFile of [
      "2025_K1_Liam_Carter_123456789.pdf",
      "Smith_John_123_45_6789_K1.pdf",
      "Smith.John.123.45.6789.pdf",
      "K1_123\u201345\u20136789.pdf",
      "K1 123 - 45 - 6789.pdf",
      "12.3456789",
      "K1 123-45.6789",
      "K1-12.3456789",
      "report.123456789",
      "report.a123456789",
      "K1.x123456789",
      "K1 123-45.pdf6789",
    ]) {
      const safe = sanitizeTaxFilename(trickyFile);
      expect(containsTinLikeSequence(safe), `Expected ${trickyFile} -> ${safe} to have no TIN`).toBe(false);
      expect(safe).not.toContain("6789");
    }

    // Modern IRS Box F label ("Name, address, city, state, and ZIP code for partner entered in E") + spaced-hyphen Partner TIN
    const modernBoxF = parseK1HintsFromText(
      "E Partner's SSN or TIN 123 - 45 - 6789 F Name, address, city, state, and ZIP code for partner entered in E: Jane Q Investor LLC",
      "k1.pdf"
    );
    expect(modernBoxF.taxIdLast4).toBe("6789");
    expect(modernBoxF.entityNameHint).toBe("Jane Q Investor LLC");
    const fromDotText = parseK1HintsFromText(
      "Partner's name: John Smith 123.45.6789 123 99999 45 6789",
      "2025_K1_Liam_Carter_123456789.pdf"
    );
    expect(containsTinLikeSequence(fromDotText.entityNameHint)).toBe(false);
    expect(fromDotText.entityNameHint).toBe("John Smith");
    const fromTinFile = parseK1HintsFromText("", "2025_K1_Liam_Carter_123456789.pdf");
    expect(fromTinFile.taxYearHint).toBe(2025);
    expect(fromTinFile.entityNameHint).toBe("Liam Carter");
    expect(containsTinLikeSequence(fromTinFile.entityNameHint)).toBe(false);

    const sample2 = parseK1HintsFromText(
      "Form 1065 Tax Year 2024 SSN XXX-XX-4321 Recipient's name: Jane Investor Trust 123-45-4321",
      "2024_Jane_K1.pdf"
    );
    expect(sample2.taxIdLast4).toBe("4321");
    expect(sample2.taxYearHint).toBe(2024);
    expect(containsTinLikeSequence(sample2.entityNameHint)).toBe(false);

    // Fallback to filename when PDF has no extractable text (e.g. scanned K-1)
    const scanned = parseK1HintsFromText("", "2025_K1_Oakwood_Bob_Smith.pdf");
    expect(scanned.taxIdLast4).toBeNull();
    expect(scanned.taxYearHint).toBe(2025);
    expect(scanned.entityNameHint).toContain("Oakwood Bob Smith");
  });

  it("end-to-end: K-1 matching, mandatory confirmation, K-1 ready queue notice, strongest-factor step-up, CPA share scoping, requests, FMV letter, soft delete, and 03:00 R2 JSONL backups", async () => {
    const sentEmails: EmailMessageBuilder[] = [];
    const queuedBatches: Array<Array<{ body: EmailQueueMessage }>> = [];

    const testEnv: Partial<typeof env> = {
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      SETUP_TOKEN,
      TURNSTILE_SITE_KEY: "0x4AAAAAA_tax_prod_site",
      TURNSTILE_SECRET_KEY: "0x4AAAAAA_tax_prod_secret",
      EMAIL: {
        send: async (msg: EmailMessageBuilder) => {
          sentEmails.push(msg);
          return { messageId: `msg-${sentEmails.length}` };
        },
      },
      EMAIL_QUEUE: {
        send: async (body: EmailQueueMessage) => {
          queuedBatches.push([{ body }]);
        },
        sendBatch: async (messages: Iterable<{ body: EmailQueueMessage }>) => {
          queuedBatches.push(Array.from(messages));
        },
      } as unknown as Queue<EmailQueueMessage>,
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
            firmName: "Summit Tax Partners",
            senderEmail: "tax@tax.creinvestor.app",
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
    const adminTotpCode = await generateTotpCodeForStep(
      initTotp.secretBase32,
      Math.floor(Date.now() / 30_000)
    );
    const completeRes = await apiReq(
      "POST",
      "/api/setup/complete",
      {
        setupToken: SETUP_TOKEN,
        adminEmail: "admin@summit.test",
        adminFullName: "Admin Sponsor",
        adminPassword: "Admin-Tax-Password-2026!",
        totpCode: adminTotpCode,
        turnstileToken: "ts-setup-ok",
      },
      { envOverride: testEnv }
    );
    expect(completeRes.status).toBe(201);
    const adminCookie = extractCookie(completeRes);

    // 2. Create 2 offerings, 2 investors + encrypted TIN profiles + holdings + transactions
    const off1 = (await (
      await apiReq(
        "POST",
        "/api/ledger/offerings",
        { name: "Riverfront Apartments", slug: "riverfront-apts", offeringRule: "506b" },
        { cookie: adminCookie, envOverride: testEnv }
      )
    ).json()) as { id: string };
    const off2 = (await (
      await apiReq(
        "POST",
        "/api/ledger/offerings",
        { name: "Oakwood Plaza", slug: "oakwood-plaza", offeringRule: "506c" },
        { cookie: adminCookie, envOverride: testEnv }
      )
    ).json()) as { id: string };

    const cLiam = (await (
      await apiReq(
        "POST",
        "/api/crm/contacts",
        { firstName: "Liam", lastName: "Investor", email: "liam@lp.test", status: "active_investor" },
        { cookie: adminCookie, envOverride: testEnv }
      )
    ).json()) as { id: string };
    const cBob = (await (
      await apiReq(
        "POST",
        "/api/crm/contacts",
        { firstName: "Bob", lastName: "Capital", email: "bob@lp.test", status: "active_investor" },
        { cookie: adminCookie, envOverride: testEnv }
      )
    ).json()) as { id: string };

    const pLiamRes = await apiReq(
      "POST",
      `/api/crm/contacts/${cLiam.id}/profiles`,
      {
        profileName: "Riverview LLC",
        entityType: "llc",
        legalName: "Riverview Holdings LLC",
      },
      { cookie: adminCookie, envOverride: testEnv }
    );
    expect(pLiamRes.status).toBe(201);
    const pLiam = (await pLiamRes.json()) as { id: string };
    expect(
      (
        await apiReq(
          "PUT",
          `/api/crm/profiles/${pLiam.id}/tax-id`,
          { taxIdType: "ein", taxId: "84-1238842" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(200);

    const pBobRes = await apiReq(
      "POST",
      `/api/crm/contacts/${cBob.id}/profiles`,
      {
        profileName: "Bob Family Trust",
        entityType: "trust",
        legalName: "Bob Capital Revocable Trust",
      },
      { cookie: adminCookie, envOverride: testEnv }
    );
    expect(pBobRes.status).toBe(201);
    const pBob = (await pBobRes.json()) as { id: string };
    expect(
      (
        await apiReq(
          "PUT",
          `/api/crm/profiles/${pBob.id}/tax-id`,
          { taxIdType: "ssn", taxId: "123-45-1199" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(200);

    const hLiam = (await (
      await apiReq(
        "POST",
        "/api/ledger/holdings",
        { offeringId: off1.id, profileId: pLiam.id, committedCents: 20_000_000 },
        { cookie: adminCookie, envOverride: testEnv }
      )
    ).json()) as { id: string };
    await apiReq(
      "POST",
      "/api/ledger/holdings",
      { offeringId: off2.id, profileId: pBob.id, committedCents: 15_000_000 },
      { cookie: adminCookie, envOverride: testEnv }
    );
    await apiReq(
      "POST",
      "/api/ledger/transactions",
      {
        holdingId: hLiam.id,
        txType: "contribution",
        amountCents: 18_000_000,
        effectiveDate: "2025-06-15",
        status: "posted",
      },
      { cookie: adminCookie, envOverride: testEnv }
    );

    // Seed Liam (investor, NO TOTP), Bob (investor WITH TOTP!), and CPA (`cpa_tax_only` share on Liam's LLC!)
    const nowIso = new Date().toISOString();
    const liamUserId = crypto.randomUUID();
    const bobUserId = crypto.randomUUID();
    const cpaUserId = crypto.randomUUID();
    const [liamHash, bobHash, cpaHash] = await Promise.all([
      hashPassword("Liam-Portal-Pass-2026!"),
      hashPassword("Bob-Portal-Pass-2026!"),
      hashPassword("Cpa-Portal-Pass-2026!"),
    ]);

    const bobTotpSecret = generateTotpSecret();
    const keyState = await resolveKeyRingState(fullEnv);
    if (keyState.status !== "ok") throw new Error("Expected healthy key ring");
    const bobTotpEnc = await encryptField(keyState.ring, {
      table: "users",
      column: "totp_secret",
      rowId: bobUserId,
      plaintext: bobTotpSecret,
    });

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
         VALUES (?1, 'liam@lp.test', 'Liam Investor', 'investor', ?2, 0, 1, ?3, ?3)`
      ).bind(liamUserId, liamHash, nowIso),
      env.DB.prepare(
        `INSERT INTO users (id, email, full_name, role, password_hash, totp_secret_enc, totp_enabled, is_active, created_at, updated_at)
         VALUES (?1, 'bob@lp.test', 'Bob Capital', 'investor', ?2, ?3, 1, 1, ?4, ?4)`
      ).bind(bobUserId, bobHash, bobTotpEnc, nowIso),
      env.DB.prepare(
        `INSERT INTO users (id, email, full_name, role, password_hash, totp_enabled, is_active, created_at, updated_at)
         VALUES (?1, 'cpa@firm.test', 'Clara CPA', 'investor', ?2, 0, 1, ?3, ?3)`
      ).bind(cpaUserId, cpaHash, nowIso),
      env.DB.prepare("UPDATE contacts SET user_id = ?1 WHERE id = ?2").bind(liamUserId, cLiam.id),
      env.DB.prepare("UPDATE contacts SET user_id = ?1 WHERE id = ?2").bind(bobUserId, cBob.id),
    ]);

    // Grant `cpa_tax_only` share on Liam's profile
    expect(
      (
        await apiReq(
          "POST",
          `/api/crm/profiles/${pLiam.id}/shares`,
          { sharedWithUserId: cpaUserId, permission: "cpa_tax_only" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(201);

    // Upload a general non-tax doc on Liam's profile to verify `cpa_tax_only` is denied general docs!
    const genForm = new FormData();
    genForm.append("file", new File([new Uint8Array([1, 2, 3, 4])], "memo.pdf", { type: "application/pdf" }));
    genForm.append("category", "general");
    genForm.append("title", "General Profile Note");
    genForm.append("profileId", pLiam.id);
    const genDoc = (await (
      await apiReq("POST", "/api/documents", genForm, { cookie: adminCookie, envOverride: testEnv })
    ).json()) as { id: string };

    // 3. Candidate Matching (NO blind index — uses tax_id_last4 + name + holdings!)
    // B1: Server MUST reject matching hints that contain a full TIN (hyphen, underscore, dot, or 5+ digits)!
    for (const badFilename of [
      "2025_K1_123456789.pdf",
      "Smith_John_123_45_6789_K1.pdf",
      "Smith.John.123.45.6789.pdf",
    ]) {
      expect(
        (
          await apiReq(
            "POST",
            "/api/tax/match-candidates",
            {
              hints: [{ clientFileId: "bad-tin", filename: badFilename }],
            },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(400);
    }

    const matchRes = await apiReq(
      "POST",
      "/api/tax/match-candidates",
      {
        hints: [
          {
            clientFileId: "file-1",
            filename: "2025_Riverview_K1.pdf",
            taxIdLast4: "8842",
            entityNameHint: "Riverview Holdings LLC",
            offeringNameHint: "Riverfront Apartments",
            taxYearHint: 2025,
          },
        ],
      },
      { cookie: adminCookie, envOverride: testEnv }
    );
    expect(matchRes.status).toBe(200);
    const matchBody = (await matchRes.json()) as {
      matches: Array<{
        clientFileId: string;
        requiresHumanConfirmation: boolean;
        candidates: Array<{ profileId: string; confidenceScore: number; matchReasons: string[] }>;
      }>;
    };
    expect(matchBody.matches[0]!.requiresHumanConfirmation).toBe(true);
    expect(matchBody.matches[0]!.candidates[0]!.profileId).toBe(pLiam.id);
    expect(matchBody.matches[0]!.candidates[0]!.confidenceScore).toBeGreaterThanOrEqual(90);

    // 4. Mandatory human confirmation gate & PDF-only K-1 enforcement
    const k1LiamBytes = new TextEncoder().encode("%PDF-1.4\n% 2025 Schedule K-1 for Riverview Holdings LLC\n%%EOF");
    const unconfirmedForm = new FormData();
    unconfirmedForm.append("file", new File([k1LiamBytes], "2025_Liam_K1.pdf", { type: "application/pdf" }));
    unconfirmedForm.append("category", "tax_k1");
    unconfirmedForm.append("profileId", pLiam.id);
    unconfirmedForm.append("taxYear", "2025");
    expect(
      (await apiReq("POST", "/api/tax/documents", unconfirmedForm, { cookie: adminCookie, envOverride: testEnv })).status
    ).toBe(400);

    // Opt Liam out of investor_updates to prove transactional K-1 Ready notification STILL sends!
    await env.DB.prepare(
      `INSERT INTO email_unsubscribes (id, email, list_type, source, unsubscribed_at)
       VALUES (?1, 'liam@lp.test', 'investor_updates', 'preference_center', ?2)`
    )
      .bind(crypto.randomUUID(), nowIso)
      .run();

    // Confirmed K-1 upload for Liam — deliberately pass a full TIN in the raw filename to prove server redacts it (B1)!
    queuedBatches.length = 0;
    const confirmedLiamForm = new FormData();
    confirmedLiamForm.append(
      "file",
      new File([k1LiamBytes], "2025_Liam_84-1238842_K1.pdf", { type: "application/pdf" })
    );
    confirmedLiamForm.append("category", "tax_k1");
    confirmedLiamForm.append("profileId", pLiam.id);
    confirmedLiamForm.append("offeringId", off1.id);
    confirmedLiamForm.append("taxYear", "2025");
    confirmedLiamForm.append("confirmedByHuman", "true");
    confirmedLiamForm.append("notifyInvestor", "true");
    const uploadLiamRes = await apiReq("POST", "/api/tax/documents", confirmedLiamForm, {
      cookie: adminCookie,
      envOverride: testEnv,
    });
    expect(uploadLiamRes.status).toBe(201);
    const uploadLiamBody = (await uploadLiamRes.json()) as {
      id: string;
      filename: string;
      notification: { queued: boolean; deliveryId: string };
    };
    const liamK1Id = uploadLiamBody.id;
    expect(uploadLiamBody.filename).not.toContain("84-1238842");
    expect(containsTinLikeSequence(uploadLiamBody.filename)).toBe(false);
    expect(uploadLiamBody.notification.queued).toBe(true);

    // NB4: Double-calling Notify returns 200 cleanly without 500 on UNIQUE(document_id, contact_id)
    expect(
      (
        await apiReq("POST", `/api/tax/documents/${liamK1Id}/notify`, {}, {
          cookie: adminCookie,
          envOverride: testEnv,
        })
      ).status
    ).toBe(200);
    // Queue message MUST contain ONLY `{ deliveryId }` (zero PII/tax details!)
    expect(Object.keys(queuedBatches[0]![0]!.body)).toEqual(["deliveryId"]);
    expect(queuedBatches[0]![0]!.body.deliveryId).toBe(uploadLiamBody.notification.deliveryId);

    // Process EMAIL_QUEUE -> sends transactional K-1 Ready email with NO attachment & NO TIN!
    sentEmails.length = 0;
    const k1Batch = makeQueueBatch("creinvestor-email-queue", [uploadLiamBody.notification.deliveryId]);
    await worker.queue(k1Batch.batch, fullEnv);
    expect(k1Batch.acked).toHaveLength(1);
    expect(sentEmails).toHaveLength(1);
    expect(sentEmails[0]!.to).toBe("liam@lp.test");
    expect(sentEmails[0]!.subject).toContain("2025 Schedule K-1");
    expect(sentEmails[0]!.text).toContain("https://tax.creinvestor.app/app/tax-center");
    expect(sentEmails[0]!.text).not.toContain("84-1238842");
    expect((sentEmails[0] as unknown as { attachments?: unknown }).attachments).toBeUndefined();

    // Upload K-1 for Bob as well
    const k1BobBytes = new TextEncoder().encode("%PDF-1.4\n% 2025 Schedule K-1 for Bob Family Trust\n%%EOF");
    const confirmedBobForm = new FormData();
    confirmedBobForm.append("file", new File([k1BobBytes], "2025_Bob_K1.pdf", { type: "application/pdf" }));
    confirmedBobForm.append("category", "tax_k1");
    confirmedBobForm.append("profileId", pBob.id);
    confirmedBobForm.append("offeringId", off2.id);
    confirmedBobForm.append("taxYear", "2025");
    confirmedBobForm.append("confirmedByHuman", "true");
    confirmedBobForm.append("notifyInvestor", "false");
    const uploadBobRes = await apiReq("POST", "/api/tax/documents", confirmedBobForm, {
      cookie: adminCookie,
      envOverride: testEnv,
    });
    expect(uploadBobRes.status).toBe(201);
    const bobK1Id = ((await uploadBobRes.json()) as { id: string }).id;

    // 5. Expected delivery dates & portfolio-wide K-1 tracker
    expect(
      (
        await apiReq(
          "PUT",
          "/api/tax/expectations",
          {
            offeringId: off2.id,
            taxYear: 2025,
            expectedDeliveryDate: "2026-03-15",
            status: "ready",
            notes: "CPA finalized",
          },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(200);

    const trackerRes = await apiReq("GET", "/api/tax/tracker?taxYear=2025", null, {
      cookie: adminCookie,
      envOverride: testEnv,
    });
    expect(trackerRes.status).toBe(200);
    const tracker = (await trackerRes.json()) as {
      rows: Array<{ profileId: string; k1Status: string; expectedDeliveryDate: string | null }>;
    };
    const liamTrack = tracker.rows.find((r) => r.profileId === pLiam.id);
    const bobTrack = tracker.rows.find((r) => r.profileId === pBob.id);
    expect(liamTrack?.k1Status).toBe("notified");
    expect(bobTrack?.k1Status).toBe("uploaded");
    expect(bobTrack?.expectedDeliveryDate).toBe("2026-03-15");

    // 6. Strongest-Enrolled-Factor Step-Up Enforcement on Tax Downloads!
    // 6A. Liam (NO TOTP enrolled -> Email-OTP step-up allowed)
    const liamLogin = await apiReq(
      "POST",
      "/api/auth/login",
      { email: "liam@lp.test", password: "Liam-Portal-Pass-2026!", turnstileToken: "ts-login-liam" },
      { envOverride: testEnv }
    );
    expect(liamLogin.status).toBe(200);
    let liamCookie = extractCookie(liamLogin);

    const liamPreStepUp = await apiReq("GET", `/api/documents/${liamK1Id}/download`, null, {
      cookie: liamCookie,
      envOverride: testEnv,
    });
    expect(liamPreStepUp.status).toBe(403);
    expect((await liamPreStepUp.json()) as { code: string; allowedMethods: string[] }).toMatchObject({
      code: "STEP_UP_REQUIRED",
      allowedMethods: ["email_otp"],
    });

    sentEmails.length = 0;
    expect(
      (
        await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, {
          cookie: liamCookie,
          envOverride: testEnv,
        })
      ).status
    ).toBe(200);
    const liamOtp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
    const liamStepUpRes = await apiReq(
      "POST",
      "/api/auth/step-up/verify",
      { method: "email_otp", code: liamOtp },
      { cookie: liamCookie, envOverride: testEnv }
    );
    expect(liamStepUpRes.status).toBe(200);
    liamCookie = extractCookie(liamStepUpRes);

    const liamDl = await apiReq("GET", `/api/documents/${liamK1Id}/download`, null, {
      cookie: liamCookie,
      envOverride: testEnv,
    });
    expect(liamDl.status).toBe(200);
    expect(liamDl.headers.get("Content-Disposition")).toContain("attachment");
    expect(liamDl.headers.get("Cache-Control")).toBe("no-store");
    expect(new Uint8Array(await liamDl.arrayBuffer())).toEqual(k1LiamBytes);

    // 6B. Bob (TOTP enrolled -> CANNOT downgrade to Email-OTP; MUST use TOTP!)
    const bobLogin = await apiReq(
      "POST",
      "/api/auth/login",
      { email: "bob@lp.test", password: "Bob-Portal-Pass-2026!", turnstileToken: "ts-login-bob" },
      { envOverride: testEnv }
    );
    expect(bobLogin.status).toBe(200);
    let bobCookie = extractCookie(bobLogin);
    const bobMfaCode = await generateTotpCodeForStep(bobTotpSecret, Math.floor(Date.now() / 30_000));
    const bobMfaRes = await apiReq(
      "POST",
      "/api/auth/mfa/verify",
      { method: "totp", code: bobMfaCode },
      { cookie: bobCookie, envOverride: testEnv }
    );
    expect(bobMfaRes.status).toBe(200);
    bobCookie = extractCookie(bobMfaRes);

    // Expire Bob's initial step-up timestamp so we test fresh step-up enforcement cleanly
    await env.DB.prepare("UPDATE sessions SET step_up_verified_at = NULL, step_up_method = NULL WHERE user_id = ?1")
      .bind(bobUserId)
      .run();

    const bobPreStepUp = await apiReq("GET", `/api/documents/${bobK1Id}/download`, null, {
      cookie: bobCookie,
      envOverride: testEnv,
    });
    expect(bobPreStepUp.status).toBe(403);
    expect((await bobPreStepUp.json()) as { allowedMethods: string[] }).toMatchObject({
      code: "STEP_UP_REQUIRED",
      allowedMethods: ["totp"],
    });

    // Email-OTP downgrade attempt MUST fail 403 for TOTP-enrolled investor!
    expect(
      (
        await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, {
          cookie: bobCookie,
          envOverride: testEnv,
        })
      ).status
    ).toBe(403);

    // Verify with TOTP (next step or current step)
    const bobStepUpCode = await generateTotpCodeForStep(
      bobTotpSecret,
      Math.floor(Date.now() / 30_000) + 1
    );
    const bobStepUpRes = await apiReq(
      "POST",
      "/api/auth/step-up/verify",
      { method: "totp", code: bobStepUpCode },
      { cookie: bobCookie, envOverride: testEnv }
    );
    expect(bobStepUpRes.status).toBe(200);
    bobCookie = extractCookie(bobStepUpRes);

    // Bob downloads his own K-1 (200), but CANNOT download Liam's K-1 (403 IDOR!)
    expect(
      (await apiReq("GET", `/api/documents/${bobK1Id}/download`, null, { cookie: bobCookie, envOverride: testEnv })).status
    ).toBe(200);
    expect(
      (await apiReq("GET", `/api/documents/${liamK1Id}/download`, null, { cookie: bobCookie, envOverride: testEnv })).status
    ).toBe(403);

    // 6C. `cpa_tax_only` share: sees Liam's K-1, DENIED general doc, requires own step-up for K-1!
    const cpaLogin = await apiReq(
      "POST",
      "/api/auth/login",
      { email: "cpa@firm.test", password: "Cpa-Portal-Pass-2026!", turnstileToken: "ts-login-cpa" },
      { envOverride: testEnv }
    );
    let cpaCookie = extractCookie(cpaLogin);

    const cpaPortalTax = (await (
      await apiReq("GET", "/api/portal/tax-documents", null, { cookie: cpaCookie, envOverride: testEnv })
    ).json()) as { documents: Array<{ id: string }> };
    expect(cpaPortalTax.documents.map((d) => d.id)).toEqual([liamK1Id]);

    // CPA denied non-tax document on Liam's profile!
    expect(
      (await apiReq("GET", `/api/documents/${genDoc.id}/download`, null, { cookie: cpaCookie, envOverride: testEnv })).status
    ).toBe(403);
    // CPA denied K-1 before step-up, allowed after step-up!
    expect(
      (await apiReq("GET", `/api/documents/${liamK1Id}/download`, null, { cookie: cpaCookie, envOverride: testEnv })).status
    ).toBe(403);
    sentEmails.length = 0;
    await apiReq("POST", "/api/auth/step-up/request-email-otp", {}, { cookie: cpaCookie, envOverride: testEnv });
    const cpaOtp = /\b(\d{6})\b/.exec(sentEmails[0]!.text ?? "")![1]!;
    const cpaStepUp = await apiReq(
      "POST",
      "/api/auth/step-up/verify",
      { method: "email_otp", code: cpaOtp },
      { cookie: cpaCookie, envOverride: testEnv }
    );
    cpaCookie = extractCookie(cpaStepUp);
    expect(
      (await apiReq("GET", `/api/documents/${liamK1Id}/download`, null, { cookie: cpaCookie, envOverride: testEnv })).status
    ).toBe(200);

    // 7. Investor/CPA "Request Tax Documents" workflow + Printable FMV Letter
    const reqCreate = await apiReq(
      "POST",
      "/api/portal/tax-requests",
      { profileId: pLiam.id, offeringId: off1.id, taxYear: 2025, documentType: "fmv_letter", notes: "Need for IRA custodian" },
      { cookie: cpaCookie, envOverride: testEnv }
    );
    expect(reqCreate.status).toBe(201);
    const reqId = ((await reqCreate.json()) as { id: string }).id;

    // Cross-profile request denied (Bob cannot request for Liam's profile!)
    expect(
      (
        await apiReq(
          "POST",
          "/api/portal/tax-requests",
          { profileId: pLiam.id, taxYear: 2025, documentType: "tax_k1" },
          { cookie: bobCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(403);

    // Sponsor lists & fulfills request
    const sponsorReqs = (await (
      await apiReq("GET", "/api/tax/requests?status=open", null, { cookie: adminCookie, envOverride: testEnv })
    ).json()) as { requests: Array<{ id: string }> };
    expect(sponsorReqs.requests.some((r) => r.id === reqId)).toBe(true);
    expect(
      (
        await apiReq(
          "PATCH",
          `/api/tax/requests/${reqId}`,
          { status: "fulfilled", resolutionNote: "FMV ready in portal" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(200);

    // Printable FMV Letter: masked TIN only, exact historical integer-cent totals (B2), CPA field minimization (NB2), rejects invalid date & IDOR!
    const fmvRes = await apiReq(
      "GET",
      `/api/portal/fmv-letter?profileId=${pLiam.id}&asOfDate=2025-12-31`,
      null,
      { cookie: cpaCookie, envOverride: testEnv }
    );
    expect(fmvRes.status).toBe(200);
    const fmvBody = (await fmvRes.json()) as {
      letter: {
        firmName: string;
        profile: { maskedTaxId: string };
        positions: Array<{ committedCents: number | null; estimatedFmvCents: number }>;
        totalCommittedCents: number | null;
        totalFundedCents: number;
        totalEstimatedFmvCents: number;
      };
    };
    expect(fmvBody.letter.firmName).toBe("Summit Tax Partners");
    expect(fmvBody.letter.profile.maskedTaxId).toBe("**-***8842");
    expect(JSON.stringify(fmvBody)).not.toContain("84-1238842");
    // NB2: `cpa_tax_only` share gets FMV basis without committedCents / ownershipBps / distributions!
    expect(fmvBody.letter.totalCommittedCents).toBeNull();
    expect(fmvBody.letter.positions[0]!.committedCents).toBeNull();
    expect(JSON.stringify(fmvBody)).not.toContain("ownershipBps");
    expect(JSON.stringify(fmvBody)).not.toContain("totalDistributionsAsOfCents");
    expect(fmvBody.letter.totalFundedCents).toBe(18_000_000);
    expect(fmvBody.letter.totalEstimatedFmvCents).toBe(18_000_000);

    // B2: As of 2025-01-31 (BEFORE Liam's 2025-06-15 contribution), holding MUST NOT fall back to current funded_cents!
    const fmvBeforeFundingRes = await apiReq(
      "GET",
      `/api/portal/fmv-letter?profileId=${pLiam.id}&asOfDate=2025-01-31`,
      null,
      { cookie: liamCookie, envOverride: testEnv }
    );
    expect(fmvBeforeFundingRes.status).toBe(200);
    const fmvBeforeFunding = (await fmvBeforeFundingRes.json()) as {
      letter: { positions: unknown[]; totalEstimatedFmvCents: number };
    };
    expect(fmvBeforeFunding.letter.positions).toHaveLength(0);
    expect(fmvBeforeFunding.letter.totalEstimatedFmvCents).toBe(0);

    // B2: Holding that was open on 2025-12-31, then fully returned capital & redeemed on 2026-02-01:
    // - PATCH status='redeemed' MUST succeed (200)!
    // - asOfDate=2025-12-31 STILL reports $180,000 even though holding status='redeemed'!
    // - asOfDate=2026-03-01 reports $0 (NOT falling back to funded_cents)!
    const rocRes = await apiReq(
      "POST",
      "/api/ledger/transactions",
      {
        holdingId: hLiam.id,
        txType: "return_of_capital",
        amountCents: 18_000_000,
        effectiveDate: "2026-02-01",
        status: "posted",
      },
      { cookie: adminCookie, envOverride: testEnv }
    );
    expect(rocRes.status).toBe(201);
    const redeemRes = await apiReq(
      "PATCH",
      `/api/ledger/holdings/${hLiam.id}`,
      { status: "redeemed" },
      { cookie: adminCookie, envOverride: testEnv }
    );
    expect(redeemRes.status).toBe(200);
    const fmvPriorYearExited = (await (
      await apiReq(
        "GET",
        `/api/portal/fmv-letter?profileId=${pLiam.id}&asOfDate=2025-12-31`,
        null,
        { cookie: liamCookie, envOverride: testEnv }
      )
    ).json()) as { letter: { totalEstimatedFmvCents: number; totalCommittedCents: number | null } };
    expect(fmvPriorYearExited.letter.totalEstimatedFmvCents).toBe(18_000_000);
    expect(fmvPriorYearExited.letter.totalCommittedCents).toBe(20_000_000);

    const fmvAfterFullRoc = (await (
      await apiReq(
        "GET",
        `/api/portal/fmv-letter?profileId=${pLiam.id}&asOfDate=2026-03-01`,
        null,
        { cookie: liamCookie, envOverride: testEnv }
      )
    ).json()) as { letter: { totalEstimatedFmvCents: number } };
    expect(fmvAfterFullRoc.letter.totalEstimatedFmvCents).toBe(0);

    expect(
      (
        await apiReq(
          "GET",
          `/api/portal/fmv-letter?profileId=${pLiam.id}&asOfDate=2025-02-30`,
          null,
          { cookie: cpaCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(400);
    expect(
      (
        await apiReq(
          "GET",
          `/api/portal/fmv-letter?profileId=${pLiam.id}&asOfDate=2025-12-31`,
          null,
          { cookie: bobCookie, envOverride: testEnv }
        )
      ).status
    ).toBe(403);

    // 8. Soft delete tax document -> blocks download (404) while preserving locked R2 ciphertext!
    expect(
      (
        await apiReq("DELETE", `/api/tax/documents/${liamK1Id}`, null, {
          cookie: adminCookie,
          envOverride: testEnv,
        })
      ).status
    ).toBe(200);
    expect(
      (await apiReq("GET", `/api/documents/${liamK1Id}/download`, null, { cookie: liamCookie, envOverride: testEnv })).status
    ).toBe(404);
    const r2StillPresent = await env.DOCS_BUCKET.head(`enc/${liamK1Id}.cree`);
    expect(r2StillPresent).not.toBeNull();

    // 9. Daily 03:00 UTC Cron paged-SELECT JSONL off-site backup to R2 + manual admin backup run!
    await worker.scheduled(
      { cron: "0 3 * * *", scheduledTime: Date.now() } as ScheduledController,
      fullEnv,
      {} as ExecutionContext
    );

    const backupsRes = await apiReq("GET", "/api/admin/security/backups", null, {
      cookie: adminCookie,
      envOverride: testEnv,
    });
    expect(backupsRes.status).toBe(200);
    const backupsBody = (await backupsRes.json()) as {
      backups: Array<{ id: string; trigger_type: string; status: string; manifest_key: string; total_rows: number }>;
    };
    expect(backupsBody.backups.length).toBeGreaterThanOrEqual(1);
    const cronBackup = backupsBody.backups.find((b) => b.trigger_type === "cron");
    expect(cronBackup?.status).toBe("completed");
    expect(cronBackup?.manifest_key).toMatch(/^backups\/\d{4}-\d{2}-\d{2}\/.+\/manifest\.json$/);

    // Verify manifest & part SHA-256 digests in R2, excluded ephemeral tables, and ciphertext-only TINs!
    const manifestObj = await env.DOCS_BUCKET.get(cronBackup!.manifest_key);
    expect(manifestObj).not.toBeNull();
    const manifestJson = (await manifestObj!.json()) as {
      excludedTables: string[];
      tables: Array<{ table: string; rowCount: number; parts: Array<{ key: string; sha256Hex: string }> }>;
    };
    expect(manifestJson.excludedTables).toContain("sessions");
    expect(manifestJson.tables.some((t) => t.table === "sessions")).toBe(false);

    const profilesTable = manifestJson.tables.find((t) => t.table === "investor_profiles")!;
    expect(profilesTable.rowCount).toBeGreaterThanOrEqual(2);
    const profPartObj = await env.DOCS_BUCKET.get(profilesTable.parts[0]!.key);
    expect(profPartObj).not.toBeNull();
    const profPartBytes = new Uint8Array(await profPartObj!.arrayBuffer());
    const computedSha = encodeHex(new Uint8Array(await crypto.subtle.digest("SHA-256", profPartBytes)));
    expect(computedSha).toBe(profilesTable.parts[0]!.sha256Hex);
    const profPartText = new TextDecoder().decode(profPartBytes);
    expect(profPartText).toContain("f1.k1:");
    expect(profPartText).not.toContain("84-1238842");
    expect(profPartText).not.toContain("123-45-1199");

    // Manual on-demand backup by step-up sponsor_admin
    const manualBackupRes = await apiReq(
      "POST",
      "/api/admin/security/backups/run",
      {},
      { cookie: adminCookie, envOverride: testEnv }
    );
    expect(manualBackupRes.status).toBe(201);
    const manualBody = (await manualBackupRes.json()) as {
      backup: { status: string; manifestSha256Hex: string };
    };
    expect(manualBody.backup.status).toBe("completed");
    expect(manualBody.backup.manifestSha256Hex).toMatch(/^[0-9a-f]{64}$/);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
