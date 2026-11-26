import { primaryDb } from "@server/db/primary";
import type { EmailQueueMessage, Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { sanitizeEmailHeaderText } from "@server/security/direct-email";
import { escapeHtmlText, htmlToPlainText, sanitizeUpdateHtml } from "@server/security/html-sanitize";
import { generateOpaqueToken } from "@server/security/sessions";
import { sha256Hex } from "@server/security/totp";

export type EmailListType = "investor_updates" | "marketing_prospects" | "tax_notifications";

export type ClassifiedEmailError =
  | "E_RATE_LIMIT_EXCEEDED"
  | "E_DAILY_LIMIT_EXCEEDED"
  | "E_RECIPIENT_SUPPRESSED"
  | "E_VALIDATION_ERROR"
  | "E_SENDER_DOMAIN_NOT_AVAILABLE"
  | "SEND_FAILED";

const STALE_QUEUED_THRESHOLD_MS = 72 * 60 * 60 * 1000; // 72h (< 4-day Cloudflare Queue max retention)
const STALE_SENDING_THRESHOLD_MS = 15 * 60 * 1000; // 15m stuck-sending sweep -> SEND_STATE_UNKNOWN (never auto-requeued)
const DAILY_LIMIT_DEFER_MS = 60 * 60 * 1000; // Re-enqueue deferred daily-limit deliveries after 1 hour
const SENDER_DEGRADED_DEFER_MS = 15 * 60 * 1000; // Re-enqueue deferred sender-domain deliveries after 15 minutes (M3)
const UNSUBSCRIBE_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

export function classifyEmailError(err: unknown): {
  code: ClassifiedEmailError;
  redactedMessage: string;
} {
  const raw = err instanceof Error ? err.message : String(err ?? "Unknown email error");
  if (raw.includes("E_RATE_LIMIT_EXCEEDED")) {
    return { code: "E_RATE_LIMIT_EXCEEDED", redactedMessage: "Provider rate limit exceeded" };
  }
  if (raw.includes("E_DAILY_LIMIT_EXCEEDED")) {
    return { code: "E_DAILY_LIMIT_EXCEEDED", redactedMessage: "Provider daily sending limit reached" };
  }
  if (raw.includes("E_RECIPIENT_SUPPRESSED")) {
    return { code: "E_RECIPIENT_SUPPRESSED", redactedMessage: "Recipient address is suppressed" };
  }
  if (raw.includes("E_VALIDATION_ERROR")) {
    return { code: "E_VALIDATION_ERROR", redactedMessage: "Email validation rejected by provider" };
  }
  if (raw.includes("E_SENDER_DOMAIN_NOT_AVAILABLE")) {
    return {
      code: "E_SENDER_DOMAIN_NOT_AVAILABLE",
      redactedMessage: "Sender domain is not verified/available in Cloudflare Email Service",
    };
  }
  return { code: "SEND_FAILED", redactedMessage: "Email dispatch failed" };
}

async function issueUnsubscribeToken(
  db: D1DatabaseSession | D1Database,
  options: {
    email: string;
    listType: EmailListType;
    purpose: "rfc8058_one_click" | "preference_center";
  }
): Promise<string> {
  const rawToken = generateOpaqueToken();
  const tokenHash = await sha256Hex(`unsub:${options.purpose}:${rawToken}`);
  const nowIso = new Date().toISOString();
  const expiresIso = new Date(Date.now() + UNSUBSCRIBE_TOKEN_TTL_MS).toISOString();

  await db
    .prepare(
      `INSERT INTO email_unsubscribe_tokens (id, token_hash, email, list_type, purpose, expires_at, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
    )
    .bind(
      crypto.randomUUID(),
      tokenHash,
      options.email.toLowerCase(),
      options.listType,
      options.purpose,
      expiresIso,
      nowIso
    )
    .run();

  return rawToken;
}

function formatCentsUsd(cents: number): string {
  const neg = cents < 0;
  const abs = Math.abs(cents);
  const whole = Math.floor(abs / 100).toLocaleString("en-US");
  const rem = String(abs % 100).padStart(2, "0");
  return `${neg ? "-" : ""}$${whole}.${rem}`;
}

interface DeliveryRecord {
  id: string;
  update_id: string | null;
  document_id: string | null;
  notification_type: string;
  contact_id: string | null;
  recipient_email: string;
  list_type: EmailListType;
  status: string;
  attempts: number;
}

interface TaxDocNoticeRecord {
  id: string;
  category: string;
  title: string;
  tax_year: number | null;
  soft_deleted_at: string | null;
  profile_name: string | null;
  offering_name: string | null;
}

interface UpdateRecord {
  id: string;
  title: string;
  subject: string;
  body_html: string;
  body_text: string;
  offering_id: string | null;
  include_performance_summary: number;
  email_delivery_mode: string;
}

interface FirmEmailConfig {
  firm_name: string | null;
  canonical_domain: string | null;
  sender_email: string | null;
  sender_name: string | null;
}

/**
 * Processes a batch from `creinvestor-email-queue`.
 * Security invariants (Plan v5 §2):
 * - Queue payloads contain ONLY `{ deliveryId }` (zero PII / financial figures in queue messages).
 * - Strictly 1 recipient per `env.EMAIL.send` call.
 * - Never attaches tax documents.
 * - Full error classification: rate-limit retry, daily-limit defer, suppression permanent mark,
 *   validation permanent fail, sender-domain degraded banner!
 */
export async function processEmailQueueBatch(
  batch: MessageBatch<EmailQueueMessage>,
  env: Env
): Promise<void> {
  const db = primaryDb(env.DB);
  const firm = await db
    .prepare(
      "SELECT firm_name, canonical_domain, sender_email, sender_name FROM firm_settings WHERE id = 'default'"
    )
    .first<FirmEmailConfig>();

  for (const message of batch.messages) {
    const deliveryId = message.body?.deliveryId;
    if (!deliveryId || typeof deliveryId !== "string") {
      message.ack();
      continue;
    }

    const nowClaimIso = new Date().toISOString();

    // Atomic single-consumer claim BEFORE sending prevents duplicate emails across concurrent consumers (M2).
    // Strictly claims only 'queued' or 'deferred' rows; 'sending' rows are never re-claimed (to prevent
    // duplicate sends after post-send DB errors) and are swept to SEND_STATE_UNKNOWN by hourly cron after 15m.
    const claimRes = await db
      .prepare(
        `UPDATE email_deliveries
         SET status = 'sending', attempts = attempts + 1, updated_at = ?1
         WHERE id = ?2 AND status IN ('queued', 'deferred')`
      )
      .bind(nowClaimIso, deliveryId)
      .run();

    if ((claimRes.meta?.changes ?? 0) !== 1) {
      message.ack();
      continue;
    }

    // Wrap all pre-send DB reads/token issuance so a transient pre-send failure reverts status back to 'queued'
    // and retries cleanly via the queue (instead of stranding the row in 'sending' or silently dropping it).
    let delivery: DeliveryRecord | null = null;
    let fromEmail = "";
    let fromName = "";
    let cleanSubject = "";
    let emailText = "";
    let emailHtml = "";
    let oneClickUrl: string | null = null;

    try {
      delivery = await db
        .prepare(
          `SELECT id, update_id, document_id, notification_type, contact_id, recipient_email, list_type, status, attempts
           FROM email_deliveries WHERE id = ?1`
        )
        .bind(deliveryId)
        .first<DeliveryRecord>();

      if (!delivery) {
        message.ack();
        continue;
      }

      // Re-check unsubscribe list right before sending for non-transactional lists (investor_updates / marketing_prospects).
      // Transactional `tax_notifications` (K-1 ready notices) are legal tax notices and do not honor marketing opt-outs.
      if (delivery.notification_type !== "tax_k1_ready" && delivery.list_type !== "tax_notifications") {
        const unsub = await db
          .prepare("SELECT id FROM email_unsubscribes WHERE email = ?1 AND list_type = ?2")
          .bind(delivery.recipient_email.toLowerCase(), delivery.list_type)
          .first<{ id: string }>();
        if (unsub) {
          await db
            .prepare(
              "UPDATE email_deliveries SET status = 'suppressed', last_error_code = 'UNSUBSCRIBED', updated_at = ?1 WHERE id = ?2"
            )
            .bind(new Date().toISOString(), delivery.id)
            .run();
          message.ack();
          continue;
        }
      }

      // M3: Defer (instead of exhausting 5 queue retries in 25 min -> DLQ permanent failure) when sender is unconfigured!
      if (!firm?.sender_email || !firm.canonical_domain || !env.EMAIL || typeof env.EMAIL.send !== "function") {
        const nowIso = new Date().toISOString();
        const nextRetryIso = new Date(Date.now() + SENDER_DEGRADED_DEFER_MS).toISOString();
        await db.batch([
          db
            .prepare(
              "UPDATE firm_settings SET email_sender_degraded_at = ?1, email_sender_degraded_reason = ?2, updated_at = ?1 WHERE id = 'default'"
            )
            .bind(nowIso, "Sender email or Cloudflare Email Service binding is not configured"),
          db
            .prepare(
              `UPDATE email_deliveries
               SET status = 'deferred', last_error_code = 'E_SENDER_DOMAIN_NOT_AVAILABLE',
                   last_error_message = 'Sender email not configured', next_retry_at = ?1, updated_at = ?2
               WHERE id = ?3`
            )
            .bind(nextRetryIso, nowIso, delivery.id),
        ]);
        message.ack();
        continue;
      }

      const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
      const canonicalDomain = firm.canonical_domain;
      fromEmail = sanitizeEmailHeaderText(firm.sender_email);
      fromName = sanitizeEmailHeaderText(firm.sender_name ?? firmName);

      if (delivery.notification_type === "tax_k1_ready") {
        if (!delivery.document_id) {
          await db
            .prepare(
              "UPDATE email_deliveries SET status = 'permanently_failed', last_error_code = 'DOCUMENT_NOT_FOUND', updated_at = ?1 WHERE id = ?2"
            )
            .bind(new Date().toISOString(), delivery.id)
            .run();
          message.ack();
          continue;
        }

        const taxDoc = await db
          .prepare(
            `SELECT d.id, d.category, d.title, d.tax_year, d.soft_deleted_at,
                    p.profile_name, o.name AS offering_name
             FROM documents d
             LEFT JOIN investor_profiles p ON p.id = d.profile_id
             LEFT JOIN offerings o ON o.id = d.offering_id
             WHERE d.id = ?1`
          )
          .bind(delivery.document_id)
          .first<TaxDocNoticeRecord>();

        if (!taxDoc || taxDoc.soft_deleted_at !== null) {
          await db
            .prepare(
              "UPDATE email_deliveries SET status = 'suppressed', last_error_code = 'DOCUMENT_DELETED', updated_at = ?1 WHERE id = ?2"
            )
            .bind(new Date().toISOString(), delivery.id)
            .run();
          message.ack();
          continue;
        }

        const taxPortalUrl = `https://${canonicalDomain}/app/tax-center`;
        const yearLabel = taxDoc.tax_year ? `${taxDoc.tax_year} ` : "";
        const docLabel = taxDoc.category === "tax_k1" ? "Schedule K-1" : "Tax Document";
        const offeringLine = taxDoc.offering_name ? ` for ${taxDoc.offering_name}` : "";
        const profileLine = taxDoc.profile_name ? ` (${taxDoc.profile_name})` : "";

        cleanSubject = sanitizeEmailHeaderText(
          `${firmName}: Your ${yearLabel}${docLabel} is ready in your secure portal`
        );
        // Security invariant (Plan v5): NEVER attach tax documents and NEVER include TINs or financial figures in email!
        emailHtml = `<div><p>Your <strong>${escapeHtmlText(yearLabel)}${escapeHtmlText(
          docLabel
        )}</strong>${escapeHtmlText(offeringLine)}${escapeHtmlText(
          profileLine
        )} is now available in your secure ${escapeHtmlText(
          firmName
        )} Investor Tax Center.</p><p>For your security, tax documents are never attached to email and require multi-factor step-up verification to download.</p><p><a href="${escapeHtmlText(
          taxPortalUrl
        )}">Sign in to download your tax document</a></p></div>`;
        emailText = `Your ${yearLabel}${docLabel}${offeringLine}${profileLine} is now available in your secure ${firmName} Investor Tax Center.\n\nFor your security, tax documents are never attached to email and require multi-factor step-up verification to download.\n\nSign in to download: ${taxPortalUrl}`;
      } else {
        if (!delivery.update_id) {
          await db
            .prepare(
              "UPDATE email_deliveries SET status = 'permanently_failed', last_error_code = 'UPDATE_NOT_FOUND', updated_at = ?1 WHERE id = ?2"
            )
            .bind(new Date().toISOString(), delivery.id)
            .run();
          message.ack();
          continue;
        }

        const update = await db
          .prepare(
            "SELECT id, title, subject, body_html, body_text, offering_id, include_performance_summary, email_delivery_mode FROM investor_updates WHERE id = ?1"
          )
          .bind(delivery.update_id)
          .first<UpdateRecord>();

        if (!update) {
          await db
            .prepare(
              "UPDATE email_deliveries SET status = 'permanently_failed', last_error_code = 'UPDATE_NOT_FOUND', updated_at = ?1 WHERE id = ?2"
            )
            .bind(new Date().toISOString(), delivery.id)
            .run();
          message.ack();
          continue;
        }

        const [oneClickToken, prefToken] = await Promise.all([
          issueUnsubscribeToken(db, {
            email: delivery.recipient_email,
            listType: delivery.list_type,
            purpose: "rfc8058_one_click",
          }),
          issueUnsubscribeToken(db, {
            email: delivery.recipient_email,
            listType: delivery.list_type,
            purpose: "preference_center",
          }),
        ]);

        const portalUpdatesUrl = `https://${canonicalDomain}/app/updates`;
        // RFC 8058 path token (strictly unsubscribe-only, 1 address + 1 list); Preference Center uses #token= fragment.
        oneClickUrl = `https://${canonicalDomain}/api/email/unsubscribe/${encodeURIComponent(oneClickToken)}`;
        const prefCenterUrl = `https://${canonicalDomain}/preferences#token=${encodeURIComponent(prefToken)}`;

        // Opt-in performance merge block (OFF by default; scoped strictly to this recipient contact's holdings!)
        let perfHtml = "";
        let perfText = "";
        if (update.include_performance_summary === 1 && delivery.contact_id) {
          const offeringFilter = update.offering_id ? "AND h.offering_id = ?2" : "";
          const binds = update.offering_id ? [delivery.contact_id, update.offering_id] : [delivery.contact_id];
          const summary = await db
            .prepare(
              `SELECT
                 COALESCE(SUM(h.committed_cents), 0) AS committed_cents,
                 COALESCE(SUM(h.funded_cents), 0) AS funded_cents,
                 COUNT(*) AS holding_count
               FROM holdings h
               INNER JOIN investor_profiles p ON p.id = h.profile_id
               WHERE p.contact_id = ?1 AND h.status IN ('committed', 'active') ${offeringFilter}`
            )
            .bind(...binds)
            .first<{ committed_cents: number; funded_cents: number; holding_count: number }>();

          if (summary && summary.holding_count > 0) {
            perfText = `\n\nYour Position Summary: Committed ${formatCentsUsd(summary.committed_cents)} | Funded ${formatCentsUsd(summary.funded_cents)}`;
            perfHtml = `<p><strong>Your Position Summary:</strong> Committed ${escapeHtmlText(
              formatCentsUsd(summary.committed_cents)
            )} &middot; Funded ${escapeHtmlText(formatCentsUsd(summary.funded_cents))}</p>`;
          }
        }

        // Default mode is `notification_only` (Plan v5): sends subject + portal link without exposing full prose in email.
        if (update.email_delivery_mode === "full_body") {
          // Defensive double-sanitization on render
          const cleanBodyHtml = sanitizeUpdateHtml(update.body_html);
          const cleanBodyText = htmlToPlainText(cleanBodyHtml);
          emailHtml = `<div><p><strong>${escapeHtmlText(firmName)}</strong> &mdash; ${escapeHtmlText(
            update.title
          )}</p>${cleanBodyHtml}${perfHtml}<p><a href="${escapeHtmlText(
            portalUpdatesUrl
          )}">View in Investor Portal</a></p><hr><p><a href="${escapeHtmlText(
            prefCenterUrl
          )}">Manage email preferences</a></p></div>`;
          emailText = `${firmName} — ${update.title}\n\n${cleanBodyText}${perfText}\n\nView in Investor Portal: ${portalUpdatesUrl}\n\nManage email preferences: ${prefCenterUrl}`;
        } else {
          emailHtml = `<div><p>A new investor update from <strong>${escapeHtmlText(
            firmName
          )}</strong> is ready in your secure portal:</p><p><strong>${escapeHtmlText(
            update.title
          )}</strong></p>${perfHtml}<p><a href="${escapeHtmlText(
            portalUpdatesUrl
          )}">Sign in to read update &amp; download attachments</a></p><hr><p><a href="${escapeHtmlText(
            prefCenterUrl
          )}">Manage email preferences</a></p></div>`;
          emailText = `A new investor update from ${firmName} is ready in your secure portal:\n\n${update.title}${perfText}\n\nSign in to read update & download attachments: ${portalUpdatesUrl}\n\nManage email preferences: ${prefCenterUrl}`;
        }

        cleanSubject = sanitizeEmailHeaderText(update.subject);
      }
    } catch {
      // Transient pre-send error before env.EMAIL.send: release claim back to 'queued' and retry cleanly!
      await db
        .prepare(
          "UPDATE email_deliveries SET status = 'queued', last_error_code = 'PRE_SEND_ERROR', updated_at = ?1 WHERE id = ?2 AND status = 'sending'"
        )
        .bind(new Date().toISOString(), deliveryId)
        .run()
        .catch(() => {});
      message.retry({ delaySeconds: 30 });
      continue;
    }

    if (!delivery) {
      message.ack();
      continue;
    }

    let sendRes: { messageId?: string } | void;
    try {
      sendRes = await env.EMAIL.send({
        from: fromName ? { email: fromEmail, name: fromName } : fromEmail,
        to: sanitizeEmailHeaderText(delivery.recipient_email), // Strictly 1 recipient per send!
        subject: cleanSubject,
        text: emailText,
        html: emailHtml,
        ...(oneClickUrl
          ? {
              headers: {
                "List-Unsubscribe": `<${oneClickUrl}>`,
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
              },
            }
          : {}),
      });
    } catch (err) {
      const { code, redactedMessage } = classifyEmailError(err);
      const nowIso = new Date().toISOString();

      if (code === "E_DAILY_LIMIT_EXCEEDED") {
        const nextRetryIso = new Date(Date.now() + DAILY_LIMIT_DEFER_MS).toISOString();
        await db
          .prepare(
            `UPDATE email_deliveries
             SET status = 'deferred', last_error_code = ?1,
                 last_error_message = ?2, next_retry_at = ?3, updated_at = ?4
             WHERE id = ?5`
          )
          .bind(code, redactedMessage, nextRetryIso, nowIso, delivery.id)
          .run();
        message.ack(); // Handled via deferred Cron re-enqueue instead of dead-lettering
      } else if (code === "E_SENDER_DOMAIN_NOT_AVAILABLE") {
        // M3: Defer instead of burning 5 retries in 25m -> DLQ permanent failure!
        const nextRetryIso = new Date(Date.now() + SENDER_DEGRADED_DEFER_MS).toISOString();
        await db.batch([
          db
            .prepare(
              "UPDATE firm_settings SET email_sender_degraded_at = ?1, email_sender_degraded_reason = ?2, updated_at = ?1 WHERE id = 'default'"
            )
            .bind(nowIso, redactedMessage),
          db
            .prepare(
              `UPDATE email_deliveries
               SET status = 'deferred', last_error_code = ?1, last_error_message = ?2,
                   next_retry_at = ?3, updated_at = ?4
               WHERE id = ?5`
            )
            .bind(code, redactedMessage, nextRetryIso, nowIso, delivery.id),
        ]);
        message.ack();
      } else if (code === "E_RECIPIENT_SUPPRESSED") {
        await db.batch([
          db
            .prepare(
              `UPDATE email_deliveries
               SET status = 'suppressed', last_error_code = ?1,
                   last_error_message = ?2, updated_at = ?3
               WHERE id = ?4`
            )
            .bind(code, redactedMessage, nowIso, delivery.id),
          db
            .prepare(
              `INSERT OR IGNORE INTO email_unsubscribes (id, email, list_type, source, unsubscribed_at)
               VALUES (?1, ?2, ?3, 'provider_suppression', ?4)`
            )
            .bind(crypto.randomUUID(), delivery.recipient_email.toLowerCase(), delivery.list_type, nowIso),
        ]);
        message.ack();
      } else if (code === "E_VALIDATION_ERROR") {
        await db
          .prepare(
            `UPDATE email_deliveries
             SET status = 'permanently_failed', last_error_code = ?1,
                 last_error_message = ?2, updated_at = ?3
             WHERE id = ?4`
          )
          .bind(code, redactedMessage, nowIso, delivery.id)
          .run();
        message.ack();
      } else if (code === "E_RATE_LIMIT_EXCEEDED") {
        await db
          .prepare(
            `UPDATE email_deliveries
             SET status = 'queued', last_error_code = ?1, last_error_message = ?2, updated_at = ?3
             WHERE id = ?4`
          )
          .bind(code, redactedMessage, nowIso, delivery.id)
          .run();
        message.retry({ delaySeconds: Math.min(300, 15 * Math.pow(2, Math.min(delivery.attempts, 4))) });
      } else {
        await db
          .prepare(
            `UPDATE email_deliveries
             SET status = 'queued', last_error_code = ?1, last_error_message = ?2, updated_at = ?3
             WHERE id = ?4`
          )
          .bind(code, redactedMessage, nowIso, delivery.id)
          .run();
        message.retry({ delaySeconds: 60 });
      }
      continue;
    }

    // M2: Post-send D1 status update is strictly isolated from env.EMAIL.send so a DB error NEVER triggers retry/duplicate email!
    try {
      const nowIso = new Date().toISOString();
      await db.batch([
        db
          .prepare(
            `UPDATE email_deliveries
             SET status = 'sent', provider_message_id = ?1,
                 last_error_code = NULL, last_error_message = NULL, next_retry_at = NULL,
                 sent_at = ?2, updated_at = ?2
             WHERE id = ?3`
          )
          .bind(sendRes && "messageId" in sendRes ? (sendRes.messageId ?? null) : null, nowIso, delivery.id),
        db
          .prepare(
            "UPDATE firm_settings SET email_sender_degraded_at = NULL, email_sender_degraded_reason = NULL WHERE id = 'default' AND email_sender_degraded_at IS NOT NULL"
          ),
      ]);
    } catch {
      // Email was already dispatched by Cloudflare Email Service; ack to prevent duplicate sends.
    }
    message.ack();
  }
}

/**
 * Dedicated `creinvestor-email-dlq` consumer (Plan v5 §2):
 * Marks dead-lettered deliveries as `permanently_failed` so nothing silently vanishes after 4-day queue retention.
 */
export async function processEmailDlqBatch(
  batch: MessageBatch<EmailQueueMessage>,
  env: Env
): Promise<void> {
  const db = primaryDb(env.DB);
  const nowIso = new Date().toISOString();

  for (const message of batch.messages) {
    const deliveryId = message.body?.deliveryId;
    if (deliveryId && typeof deliveryId === "string") {
      await db
        .prepare(
          `UPDATE email_deliveries
           SET status = 'permanently_failed',
               last_error_code = COALESCE(last_error_code, 'DLQ_EXHAUSTED'),
               last_error_message = COALESCE(last_error_message, 'Exhausted queue retries and moved to DLQ'),
               updated_at = ?1
           WHERE id = ?2 AND status NOT IN ('sent', 'suppressed', 'permanently_failed')`
        )
        .bind(nowIso, deliveryId)
        .run();

      await appendAuditLog(env, {
        actorId: null,
        actorRole: "system",
        action: "email.delivery_dlq_failed",
        targetType: "email_delivery",
        targetId: deliveryId,
        metadata: { reason: "DLQ_EXHAUSTED" },
      }).catch(() => {});
    }
    message.ack();
  }
}

/**
 * Hourly Cron email maintenance (Plan v5 §2):
 * 1. Expires `deferred` deliveries older than 72 hours (`DEFERRED_EXPIRED`) so broken domains don't defer forever.
 * 2. Re-enqueues due `deferred` deliveries (transitions to `queued` FIRST to eliminate re-queue races).
 * 3. Marks stuck `sending` rows older than 15 minutes as `permanently_failed` (`SEND_STATE_UNKNOWN`, never auto-requeued).
 * 4. Marks stale `queued` rows older than 72 hours as `permanently_failed` (`STALE_QUEUED_EXPIRED`).
 * 5. Prunes expired unsubscribe/preference tokens.
 */
export async function runEmailMaintenanceCron(env: Env): Promise<{
  reenqueuedCount: number;
  staleExpiredCount: number;
  unknownSendingCount: number;
}> {
  const db = primaryDb(env.DB);
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const staleCutoffIso = new Date(nowMs - STALE_QUEUED_THRESHOLD_MS).toISOString();
  const staleSendingCutoffIso = new Date(nowMs - STALE_SENDING_THRESHOLD_MS).toISOString();

  // 1. Cap deferrals at 72h from initial queued_at so permanently broken sender domains fail explicitly
  await db
    .prepare(
      `UPDATE email_deliveries
       SET status = 'permanently_failed',
           last_error_code = 'DEFERRED_EXPIRED',
           last_error_message = 'Delivery remained deferred beyond 72-hour window',
           next_retry_at = NULL,
           updated_at = ?1
       WHERE status = 'deferred' AND queued_at < ?2`
    )
    .bind(nowIso, staleCutoffIso)
    .run();

  // 2. Re-enqueue due deferred deliveries (bounded batch of 100): update status to 'queued' FIRST to prevent races!
  const { results: deferredRows } = await db
    .prepare(
      `SELECT id FROM email_deliveries
       WHERE status = 'deferred' AND (next_retry_at IS NULL OR next_retry_at <= ?1)
       ORDER BY updated_at ASC LIMIT 100`
    )
    .bind(nowIso)
    .all<{ id: string }>();

  let reenqueuedCount = 0;
  if (deferredRows.length > 0 && env.EMAIL_QUEUE) {
    const claimStmts = deferredRows.map((r) =>
      db
        .prepare(
          "UPDATE email_deliveries SET status = 'queued', next_retry_at = NULL, updated_at = ?1 WHERE id = ?2 AND status = 'deferred'"
        )
        .bind(nowIso, r.id)
    );
    const claimResults = await db.batch(claimStmts);
    const claimedIds: string[] = [];
    for (let i = 0; i < claimResults.length; i++) {
      if ((claimResults[i]?.meta?.changes ?? 0) === 1) {
        claimedIds.push(deferredRows[i]!.id);
      }
    }

    if (claimedIds.length > 0) {
      try {
        await env.EMAIL_QUEUE.sendBatch(claimedIds.map((id) => ({ body: { deliveryId: id } })));
        reenqueuedCount = claimedIds.length;
      } catch {
        // Revert to deferred so next cron tick retries enqueueing cleanly
        const revertStmts = claimedIds.map((id) =>
          db
            .prepare(
              "UPDATE email_deliveries SET status = 'deferred', next_retry_at = ?1, updated_at = ?1 WHERE id = ?2 AND status = 'queued'"
            )
            .bind(nowIso, id)
        );
        await db.batch(revertStmts);
      }
    }
  }

  // 3. Sweep stuck `sending` rows (> 15m) to SEND_STATE_UNKNOWN (never auto-requeued to avoid duplicate sends)
  const unknownSendingRes = await db
    .prepare(
      `UPDATE email_deliveries
       SET status = 'permanently_failed',
           last_error_code = 'SEND_STATE_UNKNOWN',
           last_error_message = 'Delivery remained in sending state beyond 15-minute window',
           updated_at = ?1
       WHERE status = 'sending' AND updated_at < ?2`
    )
    .bind(nowIso, staleSendingCutoffIso)
    .run();

  // 4. Sweep stale queued rows (> 72h) so nothing silently vanishes after 4-day queue retention.
  // Exclude draft updates so an interrupted draft publish can still resume cleanly later.
  const staleRes = await db
    .prepare(
      `UPDATE email_deliveries
       SET status = 'permanently_failed',
           last_error_code = 'STALE_QUEUED_EXPIRED',
           last_error_message = 'Delivery remained queued beyond 72-hour sweep window',
           updated_at = ?1
       WHERE status = 'queued'
         AND queued_at < ?2
         AND (
           update_id IS NULL
           OR EXISTS (SELECT 1 FROM investor_updates u WHERE u.id = email_deliveries.update_id AND u.status = 'published')
         )`
    )
    .bind(nowIso, staleCutoffIso)
    .run();

  // 5. Prune expired unsubscribe tokens
  await db
    .prepare("DELETE FROM email_unsubscribe_tokens WHERE expires_at < ?1")
    .bind(nowIso)
    .run();

  return {
    reenqueuedCount,
    staleExpiredCount: staleRes.meta?.changes ?? 0,
    unknownSendingCount: unknownSendingRes.meta?.changes ?? 0,
  };
}
