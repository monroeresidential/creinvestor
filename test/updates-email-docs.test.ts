import { applyD1Migrations, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { encodeBase64, parseWrappedDekKeyVersion } from "@server/crypto";
import worker, { app } from "@server/index";
import type { EmailMessageBuilder, EmailQueueMessage } from "@server/env";
import { runEmailMaintenanceCron } from "@server/security/email-service";
import { htmlToPlainText, sanitizeUpdateHtml } from "@server/security/html-sanitize";
import { invalidateKeyRingCache } from "@server/security/keyring-runtime";
import { generateTotpCodeForStep } from "@server/security/totp";

const MASTER_KEY_V1 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 23 + 11) & 0xff))
);
const MASTER_KEY_V2 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (0xc4 - i * 3) & 0xff))
);
const SETUP_TOKEN = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 29 + 0x15) & 0xff))
);
const CANONICAL_HOST = "updates.creinvestor.app";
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
  ENCRYPTION_MASTER_KEY_PREVIOUS?: string;
}): Promise<void> {
  const stub = env.AUDIT_SEQUENCER.get(env.AUDIT_SEQUENCER.idFromName("singleton"));
  await runInDurableObject(stub, (instance) => {
    const target = instance as unknown as { env: Record<string, unknown> };
    target.env.ENCRYPTION_MASTER_KEY = secrets.ENCRYPTION_MASTER_KEY;
    target.env.ENCRYPTION_MASTER_KEY_PREVIOUS = secrets.ENCRYPTION_MASTER_KEY_PREVIOUS;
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
    ack: () => {
      acked.push(deliveryId);
    },
    retry: (opts?: { delaySeconds?: number }) => {
      retried.push({ id: deliveryId, delaySeconds: opts?.delaySeconds });
    },
  }));
  const batch: MessageBatch<EmailQueueMessage> = {
    queue: queueName,
    messages,
    metadata: {} as MessageBatchMetadata,
    ackAll: () => {
      for (const m of messages) m.ack();
    },
    retryAll: () => {
      for (const m of messages) m.retry();
    },
  };
  return { batch, acked, retried };
}

describe("Commit 5: Investor Updates, Cloudflare Email Service, General Encrypted Docs & Minimal LP Portal", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("HTML allowlist sanitizer strips scripts, styles, iframes, images, event handlers & javascript: URLs while preserving safe markup", () => {
    const dirty = [
      '<script>alert("xss")</script>',
      "<style>body{display:none}</style>",
      '<iframe src="https://evil.test"></iframe>',
      '<img src="https://tracker.test/pixel.png" onerror="alert(1)" />',
      '<p style="color:red" onclick="steal()">Q4 <strong>Report</strong></p>',
      '<a href="javascript:alert(1)">bad link</a>',
      '<a href="https://creinvestor.app/docs" onclick="bad()">good link</a>',
      '<a href="mailto:ir@creinvestor.app">email us</a>',
      "<!-- hidden comment -->",
    ].join("");

    const clean = sanitizeUpdateHtml(dirty);
    expect(clean).not.toContain("<script");
    expect(clean).not.toContain("alert(");
    expect(clean).not.toContain("<style");
    expect(clean).not.toContain("<iframe");
    expect(clean).not.toContain("<img");
    expect(clean).not.toContain("onclick");
    expect(clean).not.toContain("style=");
    expect(clean).not.toContain("javascript:");
    expect(clean).not.toContain("hidden comment");
    expect(clean).toContain("<p>Q4 <strong>Report</strong></p>");
    expect(clean).toContain(
      '<a href="https://creinvestor.app/docs" rel="noopener noreferrer" target="_blank">good link</a>'
    );
    expect(clean).toContain(
      '<a href="mailto:ir@creinvestor.app" rel="noopener noreferrer" target="_blank">email us</a>'
    );
    expect(htmlToPlainText(clean)).toContain("Q4 Report");

    // Sanitizer is strictly idempotent on double-sanitization (including &amp;lt; and numeric &#38;lt; entities)
    const escapedSample = sanitizeUpdateHtml("<p>Check &amp;lt;script&amp;gt; and &#38;lt;b&amp;gt; safely</p>");
    expect(escapedSample).toContain("&amp;lt;b");
    expect(sanitizeUpdateHtml(escapedSample)).toBe(escapedSample);
  });

  it("end-to-end: test email, LP #token= invite onboarding, encrypted general docs + rotation, updates fan-out + queue error classification + DLQ + Cron + RFC 8058 unsubscribe + preference center + LP portal", async () => {
    const sentEmails: EmailMessageBuilder[] = [];
    const queuedBatches: Array<Array<{ body: EmailQueueMessage }>> = [];
    let emailBehavior:
      | "ok"
      | "rate_limit"
      | "daily_limit"
      | "suppressed"
      | "validation"
      | "domain_unavailable" = "ok";

    const testEnv: Partial<typeof env> = {
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      SETUP_TOKEN,
      TURNSTILE_SITE_KEY: "0x4AAAAAAA_prod_site",
      TURNSTILE_SECRET_KEY: "0x4AAAAAAA_prod_secret",
      EMAIL: {
        send: async (msg: EmailMessageBuilder) => {
          if (emailBehavior === "rate_limit") throw new Error("E_RATE_LIMIT_EXCEEDED: slow down");
          if (emailBehavior === "daily_limit") throw new Error("E_DAILY_LIMIT_EXCEEDED: quota");
          if (emailBehavior === "suppressed") throw new Error("E_RECIPIENT_SUPPRESSED: bounced");
          if (emailBehavior === "validation") throw new Error("E_VALIDATION_ERROR: bad addr");
          if (emailBehavior === "domain_unavailable") {
            throw new Error("E_SENDER_DOMAIN_NOT_AVAILABLE: verify DNS");
          }
          sentEmails.push(msg);
          return { messageId: `cf_msg_${sentEmails.length}` };
        },
      },
      EMAIL_QUEUE: {
        send: async (body: EmailQueueMessage) => {
          queuedBatches.push([{ body }]);
        },
        sendBatch: async (msgs: Iterable<{ body: EmailQueueMessage }>) => {
          queuedBatches.push([...msgs]);
        },
      } as unknown as typeof env.EMAIL_QUEUE,
    };

    await setAuditSequencerSecrets({
      ENCRYPTION_MASTER_KEY: MASTER_KEY_V1,
      ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
    });
    invalidateKeyRingCache();

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const params = new URLSearchParams(typeof init?.body === "string" ? init.body : "");
      const token = params.get("response") ?? "";
      let action = "login";
      if (token.startsWith("ts-setup")) action = "setup";
      else if (token.startsWith("ts-invite")) action = "invite_accept";
      return Response.json({ success: true, hostname: CANONICAL_HOST, action });
    });

    try {
      // 1. Complete Setup Wizard with senderEmail configured
      expect(
        (
          await apiReq(
            "POST",
            "https://creinvestor.sub.workers.dev/api/setup/domain",
            {
              setupToken: SETUP_TOKEN,
              canonicalDomain: CANONICAL_HOST,
              firmName: "Summit CRE Partners",
              senderEmail: "updates@updates.creinvestor.app",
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
      const totpInit = (await (
        await apiReq(
          "POST",
          "/api/setup/init-totp",
          { setupToken: SETUP_TOKEN, adminEmail: "admin@creinvestor.app" },
          { envOverride: testEnv }
        )
      ).json()) as { secretBase32: string };
      const step0 = Math.floor(Date.now() / 1000 / 30);
      const completeRes = await apiReq(
        "POST",
        "/api/setup/complete",
        {
          setupToken: SETUP_TOKEN,
          adminEmail: "admin@creinvestor.app",
          adminFullName: "Admin Sponsor",
          adminPassword: "Sponsor-Admin-Password-2026!",
          totpCode: await generateTotpCodeForStep(totpInit.secretBase32, step0),
          turnstileToken: "ts-setup-tok",
        },
        { envOverride: testEnv }
      );
      expect(completeRes.status).toBe(201);
      const adminCookie = extractCookie(completeRes);

      // 2. Test Email endpoint: degraded state on E_SENDER_DOMAIN_NOT_AVAILABLE, cleared on success + Preview OFF reminder!
      emailBehavior = "domain_unavailable";
      expect(
        (
          await apiReq("POST", "/api/admin/security/email/test", {}, {
            cookie: adminCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(503);
      const degradedRow = await env.DB.prepare(
        "SELECT email_sender_degraded_at FROM firm_settings WHERE id = 'default'"
      ).first<{ email_sender_degraded_at: string | null }>();
      expect(degradedRow?.email_sender_degraded_at).not.toBeNull();

      emailBehavior = "ok";
      const okTestEmail = await apiReq("POST", "/api/admin/security/email/test", {}, {
        cookie: adminCookie,
        envOverride: testEnv,
      });
      expect(okTestEmail.status).toBe(200);
      const okTestBody = (await okTestEmail.json()) as { warning: string | null };
      expect(okTestBody.warning).toContain("Email Preview");

      // 3. Create Contacts, Offering, Profiles, Holdings & Invite 2 LPs via single-use #token= fragment!
      const off1 = (await (
        await apiReq(
          "POST",
          "/api/ledger/offerings",
          { name: "Riverfront Apartments", slug: "riverfront-apartments", offeringRule: "506b" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const c1 = (await (
        await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: "Liam", lastName: "LP", email: "liam@investor.test", status: "active_investor" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const c2 = (await (
        await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: "Other", lastName: "LP", email: "other@investor.test", status: "prospect" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const p1 = (await (
        await apiReq(
          "POST",
          `/api/crm/contacts/${c1.id}/profiles`,
          { profileName: "Liam LLC", entityType: "llc", legalName: "Liam LLC" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };

      const h1 = (await (
        await apiReq(
          "POST",
          "/api/ledger/holdings",
          { offeringId: off1.id, profileId: p1.id, committedCents: 25_000_000 },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      expect(
        (
          await apiReq(
            "POST",
            "/api/ledger/transactions",
            { holdingId: h1.id, txType: "contribution", amountCents: 25_000_000, effectiveDate: "2026-04-01" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(201);

      // Invite Liam & Other LP
      sentEmails.length = 0;
      const inv1Res = await apiReq("POST", `/api/crm/contacts/${c1.id}/invite`, {}, {
        cookie: adminCookie,
        envOverride: testEnv,
      });
      expect(inv1Res.status).toBe(201);
      const inviteEmailText = sentEmails[0]!.text ?? "";
      // Verify token is in URL fragment (#token=), NOT query string!
      const tokenMatch = /https:\/\/updates\.creinvestor\.app\/invite#token=([^\s]+)/.exec(inviteEmailText);
      expect(tokenMatch).not.toBeNull();
      const liamInviteToken = decodeURIComponent(tokenMatch![1]!);

      // Lookup & Accept Liam's invite -> gets LP session; replay fails!
      expect(
        (
          await apiReq("POST", "/api/auth/invite/lookup", { token: liamInviteToken }, { envOverride: testEnv })
        ).status
      ).toBe(200);
      const acceptRes = await apiReq(
        "POST",
        "/api/auth/invite/accept",
        {
          token: liamInviteToken,
          password: "Liam-Secure-Password-2026!",
          turnstileToken: "ts-invite-tok",
        },
        { envOverride: testEnv }
      );
      expect(acceptRes.status).toBe(201);
      const liamCookie = extractCookie(acceptRes);

      // Replaying single-use invite token fails
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/invite/accept",
            {
              token: liamInviteToken,
              password: "Another-Password-2026!",
              turnstileToken: "ts-invite-tok",
            },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(400);

      // M1: Changing a contact's email MUST immediately revoke pending invites and block old link acceptance!
      const typoContact = (await (
        await apiReq(
          "POST",
          "/api/crm/contacts",
          { firstName: "Typo", lastName: "User", email: "typo@wrong.test", status: "prospect" },
          { cookie: adminCookie, envOverride: testEnv }
        )
      ).json()) as { id: string };
      sentEmails.length = 0;
      expect(
        (
          await apiReq("POST", `/api/crm/contacts/${typoContact.id}/invite`, {}, {
            cookie: adminCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(201);
      const oldTypoToken = decodeURIComponent(
        /invite#token=([^\s]+)/.exec(sentEmails[0]!.text ?? "")![1]!
      );
      // Correct the contact's email via PATCH
      expect(
        (
          await apiReq(
            "PATCH",
            `/api/crm/contacts/${typoContact.id}`,
            { email: "corrected@right.test" },
            { cookie: adminCookie, envOverride: testEnv }
          )
        ).status
      ).toBe(200);
      // Old invite token MUST now fail both lookup (404) and accept (400)!
      expect(
        (
          await apiReq("POST", "/api/auth/invite/lookup", { token: oldTypoToken }, { envOverride: testEnv })
        ).status
      ).toBe(404);
      expect(
        (
          await apiReq(
            "POST",
            "/api/auth/invite/accept",
            {
              token: oldTypoToken,
              password: "Hijack-Attempt-Password-2026!",
              turnstileToken: "ts-invite-tok",
            },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(400);

      // Invite & accept Other LP (no holdings in Offering 1!)
      sentEmails.length = 0;
      await apiReq("POST", `/api/crm/contacts/${c2.id}/invite`, {}, {
        cookie: adminCookie,
        envOverride: testEnv,
      });
      const otherToken = decodeURIComponent(
        /invite#token=([^\s]+)/.exec(sentEmails[0]!.text ?? "")![1]!
      );
      const otherAccept = await apiReq(
        "POST",
        "/api/auth/invite/accept",
        {
          token: otherToken,
          password: "Other-Secure-Password-2026!",
          turnstileToken: "ts-invite-tok",
        },
        { envOverride: testEnv }
      );
      expect(otherAccept.status).toBe(201);
      const otherCookie = extractCookie(otherAccept);

      // 4. General Encrypted Document Upload (rejects tax_k1, encrypts PDF into CREE v1 in R2, checks scope & MAC tamper!)
      const pdfBytes = new TextEncoder().encode("%PDF-1.4\n%CREInvestor Test Quarterly Report\n%%EOF\n");
      const badTaxFd = new FormData();
      badTaxFd.append("file", new File([pdfBytes], "k1.pdf", { type: "application/pdf" }));
      badTaxFd.append("category", "tax_k1");
      badTaxFd.append("title", "Should Be Rejected");
      expect(
        (
          await apiReq("POST", "/api/documents", badTaxFd, {
            cookie: adminCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(400);

      const docFd = new FormData();
      docFd.append("file", new File([pdfBytes], "Q4-Report.pdf", { type: "application/pdf" }));
      docFd.append("category", "quarterly_report");
      docFd.append("title", "Q4 2026 Riverfront Report");
      docFd.append("offeringId", off1.id);
      const upRes = await apiReq("POST", "/api/documents", docFd, {
        cookie: adminCookie,
        envOverride: testEnv,
      });
      expect(upRes.status).toBe(201);
      const { id: docId } = (await upRes.json()) as { id: string };

      // Raw R2 object is CREE v1 ciphertext (NOT plaintext PDF!)
      const rawR2 = await env.DOCS_BUCKET.get(`enc/${docId}.cree`);
      expect(rawR2).not.toBeNull();
      const rawBytes = new Uint8Array(await rawR2!.arrayBuffer());
      expect(new TextDecoder().decode(rawBytes.slice(0, 4))).toBe("CREE");
      expect(new TextDecoder().decode(rawBytes)).not.toContain("CREInvestor Test Quarterly Report");

      // Liam (holds Offering 1) downloads decrypted bytes cleanly; Other LP (no Offering 1 holding) gets 403!
      const liamDl = await apiReq("GET", `/api/documents/${docId}/download`, null, {
        cookie: liamCookie,
        envOverride: testEnv,
      });
      expect(liamDl.status).toBe(200);
      expect(liamDl.headers.get("Content-Disposition")).toContain("attachment");
      expect(liamDl.headers.get("Content-Length")).toBe(String(pdfBytes.byteLength));
      expect(liamDl.headers.get("Cache-Control")).toBe("no-store");
      expect(new Uint8Array(await liamDl.arrayBuffer())).toEqual(pdfBytes);

      expect(
        (
          await apiReq("GET", `/api/documents/${docId}/download`, null, {
            cookie: otherCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(403);

      // Tampering document category in D1 fails meta_mac verification!
      await env.DB.prepare("UPDATE documents SET category = 'general' WHERE id = ?1").bind(docId).run();
      expect(
        (
          await apiReq("GET", `/api/documents/${docId}/download`, null, {
            cookie: liamCookie,
            envOverride: testEnv,
          })
        ).status
      ).toBe(500);
      await env.DB.prepare("UPDATE documents SET category = 'quarterly_report' WHERE id = ?1")
        .bind(docId)
        .run();

      // 5. Investor Update Composer, Publish Fan-Out (IDs-only queue!), Queue Error Classification, DLQ, Cron & RFC 8058 Unsubscribe!
      const createUpdRes = await apiReq(
        "POST",
        "/api/updates",
        {
          title: "Q4 2026 Riverfront Update",
          subject: "Q4 2026 Update — Riverfront Apartments",
          bodyHtml: '<script>evil()</script><p>Occupancy reached <strong>96%</strong>.</p>',
          audienceType: "offering",
          offeringId: off1.id,
          includePerformanceSummary: true,
          emailDeliveryMode: "notification_only",
          attachmentDocIds: [docId],
        },
        { cookie: adminCookie, envOverride: testEnv }
      );
      expect(createUpdRes.status).toBe(201);
      const { id: updateId, bodyHtml: savedHtml } = (await createUpdRes.json()) as {
        id: string;
        bodyHtml: string;
      };
      expect(savedHtml).not.toContain("<script");
      expect(savedHtml).toContain("<strong>96%</strong>");

      // Simulate an interrupted earlier publish attempt: pre-existing queued row for Liam (c1)
      // plus a stale queued row for a contact outside this offering's audience (c2).
      const preExistingDeliveryId = crypto.randomUUID();
      const staleAudienceDeliveryId = crypto.randomUUID();
      const preNow = new Date().toISOString();
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO email_deliveries (id, update_id, contact_id, recipient_email, list_type, status, queued_at, updated_at)
           VALUES (?1, ?2, ?3, 'liam@investor.test', 'investor_updates', 'queued', ?4, ?4)`
        ).bind(preExistingDeliveryId, updateId, c1.id, preNow),
        env.DB.prepare(
          `INSERT INTO email_deliveries (id, update_id, contact_id, recipient_email, list_type, status, queued_at, updated_at)
           VALUES (?1, ?2, ?3, 'other@investor.test', 'investor_updates', 'queued', ?4, ?4)`
        ).bind(staleAudienceDeliveryId, updateId, c2.id, preNow),
      ]);

      queuedBatches.length = 0;
      const pubRes = await apiReq("POST", `/api/updates/${updateId}/publish`, {}, {
        cookie: adminCookie,
        envOverride: testEnv,
      });
      expect(pubRes.status).toBe(200);
      const pubBody = (await pubRes.json()) as { queuedCount: number };
      expect(pubBody.queuedCount).toBe(1);
      // Stale contact delivery was removed; pre-existing delivery for Liam WAS resumed and enqueued!
      expect(
        await env.DB.prepare("SELECT id FROM email_deliveries WHERE id = ?1")
          .bind(staleAudienceDeliveryId)
          .first()
      ).toBeNull();
      // Queue payload MUST carry ONLY `{ deliveryId }` (zero email/subject/financial figures)!
      const queuedMsg = queuedBatches[0]![0]!.body;
      expect(Object.keys(queuedMsg)).toEqual(["deliveryId"]);
      const deliveryId = queuedMsg.deliveryId;
      expect(deliveryId).toBe(preExistingDeliveryId);

      const fullEnv = { ...env, ...testEnv } as typeof env;

      // Test E_RATE_LIMIT_EXCEEDED -> retries with backoff!
      emailBehavior = "rate_limit";
      const rateBatch = makeQueueBatch("creinvestor-email-queue", [deliveryId]);
      await worker.queue(rateBatch.batch, fullEnv);
      expect(rateBatch.retried).toHaveLength(1);
      expect(rateBatch.acked).toHaveLength(0);

      // M3: Test E_SENDER_DOMAIN_NOT_AVAILABLE defers (acks, does NOT burn 5 queue retries -> DLQ!)
      emailBehavior = "domain_unavailable";
      const domBatch = makeQueueBatch("creinvestor-email-queue", [deliveryId]);
      await worker.queue(domBatch.batch, fullEnv);
      expect(domBatch.acked).toHaveLength(1);
      expect(domBatch.retried).toHaveLength(0);
      expect(
        (await env.DB.prepare("SELECT status, last_error_code FROM email_deliveries WHERE id = ?1").bind(deliveryId).first())
      ).toEqual({ status: "deferred", last_error_code: "E_SENDER_DOMAIN_NOT_AVAILABLE" });

      // Test E_DAILY_LIMIT_EXCEEDED -> marks 'deferred' + acks -> Cron re-enqueues!
      emailBehavior = "daily_limit";
      const dailyBatch = makeQueueBatch("creinvestor-email-queue", [deliveryId]);
      await worker.queue(dailyBatch.batch, fullEnv);
      expect(dailyBatch.acked).toHaveLength(1);
      expect(
        (await env.DB.prepare("SELECT status FROM email_deliveries WHERE id = ?1").bind(deliveryId).first<{ status: string }>())
          ?.status
      ).toBe("deferred");

      // Make next_retry_at due and run Cron maintenance -> re-enqueues cleanly!
      await env.DB.prepare(
        "UPDATE email_deliveries SET next_retry_at = '2020-01-01T00:00:00.000Z' WHERE id = ?1"
      )
        .bind(deliveryId)
        .run();
      queuedBatches.length = 0;
      // M2: Daily 03:00 cron MUST NOT overlap hourly email maintenance!
      await worker.scheduled({ cron: "0 3 * * *", scheduledTime: Date.now() } as ScheduledController, fullEnv, {} as ExecutionContext);
      expect(queuedBatches).toHaveLength(0);

      const cronRes = await runEmailMaintenanceCron(fullEnv);
      expect(cronRes.reenqueuedCount).toBe(1);
      expect(queuedBatches[0]![0]!.body).toEqual({ deliveryId });

      // M2: Concurrent / duplicate delivery of the same deliveryId MUST claim once and send ONLY ONCE!
      emailBehavior = "ok";
      sentEmails.length = 0;
      const dupBatch = makeQueueBatch("creinvestor-email-queue", [deliveryId, deliveryId]);
      await worker.queue(dupBatch.batch, fullEnv);
      expect(dupBatch.acked).toHaveLength(2);
      expect(sentEmails).toHaveLength(1);
      const sentUpdate = sentEmails[0]!;
      expect(sentUpdate.to).toBe("liam@investor.test");
      expect(sentUpdate.headers?.["List-Unsubscribe-Post"]).toBe("List-Unsubscribe=One-Click");
      const oneClickHref = /<([^>]+)>/.exec(sentUpdate.headers?.["List-Unsubscribe"] ?? "")?.[1]!;
      const prefTokenMatch = /\/preferences#token=([^\s"']+)/.exec(sentUpdate.text ?? "");
      expect(prefTokenMatch).not.toBeNull();
      const prefToken = decodeURIComponent(prefTokenMatch![1]!);

      // Test dedicated EMAIL_DLQ consumer marks dead-lettered delivery permanently_failed!
      const dlqDeliveryId = crypto.randomUUID();
      const nowIso = new Date().toISOString();
      await env.DB.prepare(
        `INSERT INTO email_deliveries (id, update_id, contact_id, recipient_email, list_type, status, queued_at, updated_at)
         VALUES (?1, ?2, ?3, 'dlq@example.test', 'investor_updates', 'queued', ?4, ?4)`
      )
        .bind(dlqDeliveryId, updateId, c2.id, nowIso)
        .run();
      const dlqBatch = makeQueueBatch("creinvestor-email-dlq", [dlqDeliveryId]);
      await worker.queue(dlqBatch.batch, fullEnv);
      expect(dlqBatch.acked).toHaveLength(1);
      const dlqRow = await env.DB.prepare(
        "SELECT status, last_error_code FROM email_deliveries WHERE id = ?1"
      )
        .bind(dlqDeliveryId)
        .first<{ status: string; last_error_code: string }>();
      expect(dlqRow).toEqual({ status: "permanently_failed", last_error_code: "DLQ_EXHAUSTED" });

      // Test Cron stale-queued sweep (>72h) AND stuck-sending sweep (>15m -> SEND_STATE_UNKNOWN, never auto-requeued!)
      const staleId = crypto.randomUUID();
      const stuckSendingId = crypto.randomUUID();
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO email_deliveries (id, update_id, contact_id, recipient_email, list_type, status, queued_at, updated_at)
           VALUES (?1, NULL, NULL, 'stale@example.test', 'investor_updates', 'queued', '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:00.000Z')`
        ).bind(staleId),
        env.DB.prepare(
          `INSERT INTO email_deliveries (id, update_id, contact_id, recipient_email, list_type, status, queued_at, updated_at)
           VALUES (?1, NULL, NULL, 'stuck@example.test', 'investor_updates', 'sending', '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:00.000Z')`
        ).bind(stuckSendingId),
      ]);
      queuedBatches.length = 0;
      const staleCron = await runEmailMaintenanceCron(fullEnv);
      expect(staleCron.staleExpiredCount).toBeGreaterThanOrEqual(1);
      expect(staleCron.unknownSendingCount).toBeGreaterThanOrEqual(1);
      expect(queuedBatches).toHaveLength(0);
      expect(
        (await env.DB.prepare("SELECT status, last_error_code FROM email_deliveries WHERE id = ?1").bind(staleId).first())
      ).toEqual({ status: "permanently_failed", last_error_code: "STALE_QUEUED_EXPIRED" });
      expect(
        (await env.DB.prepare("SELECT status, last_error_code FROM email_deliveries WHERE id = ?1").bind(stuckSendingId).first())
      ).toEqual({ status: "permanently_failed", last_error_code: "SEND_STATE_UNKNOWN" });

      // Test RFC 8058 Unsubscribe: GET MUST NOT unsubscribe (405); POST without Origin (mail-provider style) succeeds (200)!
      const getUnsub = await app.fetch(new Request(oneClickHref, { method: "GET" }), fullEnv);
      expect(getUnsub.status).toBe(405);
      const postUnsub = await app.fetch(
        new Request(oneClickHref, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: "List-Unsubscribe=One-Click",
        }),
        fullEnv
      );
      expect(postUnsub.status).toBe(200);

      // Preference Center (#token=) lookup & re-subscribe toggle
      const prefLookup = await apiReq(
        "POST",
        "/api/email/preferences/lookup",
        { token: prefToken },
        { envOverride: testEnv }
      );
      expect(prefLookup.status).toBe(200);
      expect(
        ((await prefLookup.json()) as { preferences: { investorUpdatesOptOut: boolean } }).preferences
          .investorUpdatesOptOut
      ).toBe(true);
      expect(
        (
          await apiReq(
            "POST",
            "/api/email/preferences/update",
            { token: prefToken, investorUpdatesOptOut: false },
            { envOverride: testEnv }
          )
        ).status
      ).toBe(200);

      // 6. Minimal LP Portal scoping: Liam sees update + performanceSummary + attached doc; Other LP sees []!
      const liamPortalUpdates = (await (
        await apiReq("GET", "/api/portal/updates", null, { cookie: liamCookie, envOverride: testEnv })
      ).json()) as {
        updates: Array<{
          id: string;
          attachments: Array<{ id: string }>;
          performanceSummary: { fundedCents: number } | null;
        }>;
      };
      expect(liamPortalUpdates.updates).toHaveLength(1);
      expect(liamPortalUpdates.updates[0]!.attachments.map((a) => a.id)).toEqual([docId]);
      expect(liamPortalUpdates.updates[0]!.performanceSummary?.fundedCents).toBe(25_000_000);

      const otherPortalUpdates = (await (
        await apiReq("GET", "/api/portal/updates", null, { cookie: otherCookie, envOverride: testEnv })
      ).json()) as { updates: unknown[] };
      expect(otherPortalUpdates.updates).toHaveLength(0);

      // 7. Key Rotation v1 -> v2 re-wraps documents.wrapped_dek & meta_mac in D1 WITHOUT reading R2!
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
            { cookie: adminCookie, envOverride: rotEnv }
          )
        ).status
      ).toBe(200);
      expect(
        (
          await apiReq(
            "POST",
            "/api/admin/security/key-rotation/activate",
            {},
            { cookie: adminCookie, envOverride: rotEnv }
          )
        ).status
      ).toBe(200);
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
        ...testEnv,
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      };
      await setAuditSequencerSecrets({
        ENCRYPTION_MASTER_KEY: MASTER_KEY_V2,
        ENCRYPTION_MASTER_KEY_PREVIOUS: undefined,
      });
      invalidateKeyRingCache();

      const rotDoc = await env.DB.prepare(
        "SELECT wrapped_dek, dek_key_version, meta_mac_key_version FROM documents WHERE id = ?1"
      )
        .bind(docId)
        .first<{ wrapped_dek: string; dek_key_version: number; meta_mac_key_version: number }>();
      expect(parseWrappedDekKeyVersion(rotDoc!.wrapped_dek)).toBe(2);
      expect(rotDoc!.dek_key_version).toBe(2);
      expect(rotDoc!.meta_mac_key_version).toBe(2);

      // Download still decrypts identically on v2-only!
      const postRotDl = await apiReq("GET", `/api/documents/${docId}/download`, null, {
        cookie: liamCookie,
        envOverride: v2OnlyEnv,
      });
      expect(postRotDl.status).toBe(200);
      expect(new Uint8Array(await postRotDl.arrayBuffer())).toEqual(pdfBytes);

      // Clean up test R2 objects
      const allObjs = await env.DOCS_BUCKET.list();
      for (const obj of allObjs.objects) {
        await env.DOCS_BUCKET.delete(obj.key);
      }
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
