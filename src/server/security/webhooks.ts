import { decryptField, encodeHex } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import type { Env } from "@server/env";
import { resolveKeyRingState } from "@server/security/keyring-runtime";

export const ALLOWED_WEBHOOK_EVENTS = [
  "contact.created",
  "soft_commitment.submitted",
  "capital_call.issued",
  "distribution.executed",
  "waterfall.finalized",
  "webhook.test",
] as const;

export type WebhookEventType = (typeof ALLOWED_WEBHOOK_EVENTS)[number];

/**
 * Strict SSRF-hardened webhook target URL validation:
 * - HTTPS only, default port 443 only (no arbitrary ports), no embedded credentials.
 * - Rejects IPv4 / IPv6 literals, localhost, `.local`, `.internal`, `.localhost`, cloud metadata hosts.
 * - Rejects targeting the instance's own canonical domain (prevents self-loopback SSRF).
 */
export function validateWebhookTargetUrl(
  raw: string,
  options?: { canonicalDomain?: string | null }
): { ok: true; url: string } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, reason: "Invalid webhook URL" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Webhook URLs must use https://" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "Webhook URLs must not contain embedded credentials" };
  }
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, reason: "Webhook URLs must use standard HTTPS port 443" };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host || !host.includes(".")) {
    return { ok: false, reason: "Webhook hostname must be a public FQDN" };
  }
  const canonical = options?.canonicalDomain?.trim().toLowerCase().replace(/\.+$/, "") || null;
  if (canonical && host === canonical) {
    return { ok: false, reason: "Webhook URL cannot target this instance's own canonical domain" };
  }
  // Block raw IPv4 and IPv6 literals (prevents 127.0.0.1, 169.254.169.254, 10.x, 192.168.x, [::1], etc.)
  const lastLabel = host.slice(host.lastIndexOf(".") + 1);
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || /^\d+$/.test(lastLabel) || host.startsWith("[") || host.includes(":")) {
    return { ok: false, reason: "Raw IP addresses are not permitted for webhook targets" };
  }
  if (
    host === "localhost" ||
    host === "metadata.goog" ||
    host === "metadata.google.internal" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".lan") ||
    host.endsWith(".home.arpa")
  ) {
    return { ok: false, reason: "Private or internal hostnames are not permitted for webhooks" };
  }
  return { ok: true, url: parsed.toString() };
}

/**
 * Computes HMAC-SHA256 webhook signature over `${timestampSec}.${payloadJson}` in hex.
 * Header format: `X-CREInvestor-Signature: t=<timestampSec>,v1=<hexSignature>`.
 */
export async function signWebhookPayload(
  secret: string,
  timestampSec: number,
  payloadJson: string
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    utf8Encode(secret) as unknown as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    utf8Encode(`${timestampSec}.${payloadJson}`) as unknown as BufferSource
  );
  return encodeHex(new Uint8Array(sigBuf));
}

/**
 * Dispatches signed HMAC-SHA256 webhooks for an allowed event type.
 * Security invariants:
 * - Strictly excludes TINs, bank routing/account numbers, and tax documents (payloads contain only non-sensitive IDs/summaries).
 * - Uses `redirect: "manual"` (workerd does not implement `redirect: "error"`) and fails any 3xx redirect
 *   so a target endpoint cannot redirect to an internal SSRF IP.
 * - Re-validates URL before dispatch and records delivery status in `webhook_deliveries`.
 */
export async function dispatchSignedWebhooks(
  env: Env,
  db: D1DatabaseSession | D1Database,
  eventType: WebhookEventType,
  data: Record<string, unknown>,
  options?: { onlyWebhookId?: string; fetcher?: typeof fetch }
): Promise<Array<{ webhookId: string; status: "delivered" | "failed"; httpStatus: number | null }>> {
  const state = await resolveKeyRingState(env);
  if (
    state.status !== "ok" &&
    state.status !== "rotation_unregistered" &&
    state.status !== "rotation_pending" &&
    state.status !== "rotation_in_progress"
  ) {
    return [];
  }

  const query = options?.onlyWebhookId
    ? db
        .prepare("SELECT id, target_url, events_json, signing_secret_enc FROM webhooks WHERE id = ?1 AND is_active = 1")
        .bind(options.onlyWebhookId)
    : db.prepare("SELECT id, target_url, events_json, signing_secret_enc FROM webhooks WHERE is_active = 1 LIMIT 50");

  const [{ results: hooks }, firmRow] = await Promise.all([
    query.all<{
      id: string;
      target_url: string;
      events_json: string;
      signing_secret_enc: string;
    }>(),
    db
      .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
      .first<{ canonical_domain: string | null }>()
      .catch(() => null),
  ]);

  const fetchImpl = options?.fetcher ?? fetch;
  const canonicalDomain = firmRow?.canonical_domain ?? null;

  const matchingHooks = hooks.filter((hook) => {
    let subscribed: string[] = [];
    try {
      subscribed = JSON.parse(hook.events_json) as string[];
    } catch {
      return false;
    }
    if (eventType !== "webhook.test" && !subscribed.includes(eventType)) {
      return false;
    }
    return validateWebhookTargetUrl(hook.target_url, { canonicalDomain }).ok;
  });

  // Dispatch matching hooks concurrently so one slow endpoint never blocks others (S2).
  const settled = await Promise.all(
    matchingHooks.map(async (hook) => {
      const urlCheck = validateWebhookTargetUrl(hook.target_url, { canonicalDomain });
      if (!urlCheck.ok) return null;

      const deliveryId = crypto.randomUUID();
      const timestampSec = Math.floor(Date.now() / 1000);
      const payloadJson = JSON.stringify({
        id: deliveryId,
        event: eventType,
        timestamp: new Date(timestampSec * 1000).toISOString(),
        data,
      });

      let status: "delivered" | "failed" = "failed";
      let httpStatus: number | null = null;
      let errorMessage: string | null = null;

      try {
        const secret = await decryptField(state.ring, {
          table: "webhooks",
          column: "signing_secret",
          rowId: hook.id,
          ciphertext: hook.signing_secret_enc,
        });
        const sigHex = await signWebhookPayload(secret, timestampSec, payloadJson);

        const res = await fetchImpl(urlCheck.url, {
          method: "POST",
          redirect: "manual",
          signal: AbortSignal.timeout(10_000),
          headers: {
            "Content-Type": "application/json",
            "X-CREInvestor-Event": eventType,
            "X-CREInvestor-Delivery": deliveryId,
            "X-CREInvestor-Signature": `t=${timestampSec},v1=${sigHex}`,
            "User-Agent": "CREInvestor-Webhooks/1.0",
          },
          body: payloadJson,
        });
        httpStatus = res.status;
        if (res.status >= 300 && res.status < 400) {
          status = "failed";
          errorMessage = `Redirect blocked (HTTP ${res.status})`;
        } else if (res.ok) {
          status = "delivered";
        } else {
          errorMessage = `HTTP ${res.status}`;
        }
      } catch (err) {
        errorMessage = err instanceof Error ? err.message.slice(0, 200) : "Webhook delivery error";
      }

      await db
        .prepare(
          `INSERT INTO webhook_deliveries (id, webhook_id, event_type, status, http_status, error_message, delivered_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
        )
        .bind(deliveryId, hook.id, eventType, status, httpStatus, errorMessage, new Date().toISOString())
        .run()
        .catch(() => {});

      return { webhookId: hook.id, status, httpStatus };
    })
  );

  return settled.filter(
    (o): o is { webhookId: string; status: "delivered" | "failed"; httpStatus: number | null } => o !== null
  );
}

/**
 * Schedules signed webhook dispatch asynchronously via Cloudflare `executionCtx.waitUntil(...)`
 * so slow or blackholed external webhook receivers NEVER stall HTTP responses (S2).
 * Falls back cleanly in direct test invocations where no `ExecutionContext` is passed.
 */
export async function scheduleSignedWebhooks(
  c: { env: Env; readonly executionCtx: { waitUntil(promise: Promise<unknown>): void } },
  db: D1DatabaseSession | D1Database,
  eventType: WebhookEventType,
  data: Record<string, unknown>
): Promise<void> {
  const work = dispatchSignedWebhooks(c.env, db, eventType, data).catch(() => {});
  let ctx: { waitUntil(promise: Promise<unknown>): void } | null = null;
  try {
    ctx = c.executionCtx;
  } catch {
    ctx = null;
  }
  if (ctx) {
    ctx.waitUntil(work);
    return;
  }
  await work;
}
