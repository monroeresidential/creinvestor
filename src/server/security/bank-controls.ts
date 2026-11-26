import type { Env } from "@server/env";
import { sanitizeEmailHeaderText, sendDirectTransactionalEmail } from "@server/security/direct-email";
import { escapeHtmlText } from "@server/security/html-sanitize";

export const DEFAULT_BANK_COOLING_OFF_HOURS = 72;
export const MIN_BANK_COOLING_OFF_HOURS = 24;
export const MAX_BANK_COOLING_OFF_HOURS = 720; // 30 days

/**
 * Validates a 9-digit US ABA routing number including its standard Mod-10 checksum.
 */
export function validateUsRoutingNumber(raw: string): string | null {
  const digits = raw.replace(/[\s-]/g, "");
  if (!/^\d{9}$/.test(digits)) return null;
  const d = Array.from(digits, (ch) => Number(ch));
  const checksum =
    3 * (d[0]! + d[3]! + d[6]!) + 7 * (d[1]! + d[4]! + d[7]!) + (d[2]! + d[5]! + d[8]!);
  if (checksum % 10 !== 0) return null;
  return digits;
}

export function validateBankAccountNumber(raw: string): string | null {
  const digits = raw.replace(/[\s-]/g, "");
  if (!/^\d{4,17}$/.test(digits)) return null;
  return digits;
}

export interface BankAccountPayoutState {
  status: string;
  verified_at: string | null;
  cooling_off_until: string;
}

/**
 * Shared payout eligibility guard (Commit 7 & enforced on distribution batches in Commit 9):
 * Payouts MUST be held until BOTH:
 * 1. Sponsor admin verification is complete (`verified_at !== null`, with dual-control enforced on staff entries), AND
 * 2. The configurable cooling-off window (default 72 hours) has elapsed!
 */
export function evaluateBankAccountPayoutEligibility(
  account: BankAccountPayoutState,
  nowMs = Date.now()
): { eligible: boolean; holdReason: string | null } {
  if (account.status !== "active") {
    return { eligible: false, holdReason: "Bank account is disabled" };
  }
  if (!account.verified_at) {
    return { eligible: false, holdReason: "Awaiting sponsor admin verification" };
  }
  const coolUntilMs = Date.parse(account.cooling_off_until);
  if (Number.isNaN(coolUntilMs) || coolUntilMs > nowMs) {
    return {
      eligible: false,
      holdReason: `In mandatory payout cooling-off period until ${account.cooling_off_until}`,
    };
  }
  return { eligible: true, holdReason: null };
}

/**
 * Shared payout mailing-address cooling-off eligibility guard (M7 & enforced on check payouts in Commit 9).
 */
export function evaluatePayoutAddressEligibility(
  payoutAddressCoolingOffUntil: string | null | undefined,
  nowMs = Date.now()
): { eligible: boolean; holdReason: string | null } {
  if (!payoutAddressCoolingOffUntil) {
    return { eligible: true, holdReason: null };
  }
  const coolUntilMs = Date.parse(payoutAddressCoolingOffUntil);
  if (Number.isNaN(coolUntilMs) || coolUntilMs > nowMs) {
    return {
      eligible: false,
      holdReason: `Check/mailed payouts held in mandatory cooling-off period until ${payoutAddressCoolingOffUntil}`,
    };
  }
  return { eligible: true, holdReason: null };
}

/**
 * Combined payout eligibility guard for a profile's active distribution method (Commit 7 & Commit 9):
 * - For `check`: enforces mailing-address cooling-off (`payout_address_cooling_off_until`).
 * - For `reinvest`: eligible (no external bank/check disbursement).
 * - For `ach` / wire: requires an active, verified, post-cooling-off bank account.
 */
export function evaluateProfilePayoutEligibility(options: {
  distributionPreference: string;
  payoutAddressCoolingOffUntil: string | null | undefined;
  activeBankAccount: BankAccountPayoutState | null;
  nowMs?: number;
}): { eligible: boolean; holdReason: string | null } {
  const nowMs = options.nowMs ?? Date.now();
  if (options.distributionPreference === "reinvest") {
    return { eligible: true, holdReason: null };
  }
  if (options.distributionPreference === "check") {
    return evaluatePayoutAddressEligibility(options.payoutAddressCoolingOffUntil, nowMs);
  }
  if (!options.activeBankAccount) {
    return { eligible: false, holdReason: "No active payout bank account on file" };
  }
  return evaluateBankAccountPayoutEligibility(options.activeBankAccount, nowMs);
}

/**
 * Sends immediate security alerts to BOTH the investor contact's email AND all active `sponsor_admin`
 * accounts whenever a profile's mailing address or distribution preference changes (M7).
 */
export async function sendPayoutAddressChangeFraudAlerts(
  env: Env,
  db: D1DatabaseSession | D1Database,
  options: {
    profileName: string;
    investorEmail: string | null;
    actorEmail: string;
    coolingOffUntil: string;
    changedFields: string[];
  }
): Promise<void> {
  const [firm, { results: admins }] = await Promise.all([
    db
      .prepare("SELECT firm_name, sender_email, sender_name FROM firm_settings WHERE id = 'default'")
      .first<{ firm_name: string | null; sender_email: string | null; sender_name: string | null }>(),
    db
      .prepare("SELECT email FROM users WHERE role = 'sponsor_admin' AND is_active = 1")
      .all<{ email: string }>(),
  ]);

  if (!firm?.sender_email) return;

  const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
  const recipients = new Set<string>();
  if (options.investorEmail) recipients.add(options.investorEmail.toLowerCase());
  for (const a of admins) {
    if (a.email) recipients.add(a.email.toLowerCase());
  }

  const subject = `${firmName}: Security alert — Payout address or distribution preference changed (${options.profileName})`;
  const fieldList = options.changedFields.join(", ");
  const text = [
    `Mailing address or distribution payout preferences were updated for "${options.profileName}" by ${options.actorEmail}.`,
    `Updated fields: ${fieldList}`,
    `Check/mailed payouts are held during the mandatory cooling-off period until ${options.coolingOffUntil}.`,
    "",
    "If you did not authorize this change, contact your sponsor administrator immediately.",
  ].join("\n");
  const html = `<p><strong>Security Alert:</strong> Mailing address or distribution payout preferences were updated for <strong>${escapeHtmlText(
    options.profileName
  )}</strong> by ${escapeHtmlText(options.actorEmail)}.</p><p>Updated fields: ${escapeHtmlText(
    fieldList
  )}</p><p>Mailed check payouts are held until cooling-off expiry (${escapeHtmlText(
    options.coolingOffUntil
  )}).</p><p>If you did not authorize this change, contact your sponsor administrator immediately.</p>`;

  await Promise.all(
    Array.from(recipients).map((toEmail) =>
      sendDirectTransactionalEmail(env, {
        fromEmail: firm.sender_email,
        fromName: firm.sender_name ?? firmName,
        toEmail,
        subject,
        text,
        html,
      }).catch(() => {})
    )
  );
}

/**
 * Sends immediate security alerts to BOTH the investor contact's email AND all active `sponsor_admin`
 * accounts whenever payout bank details are added or modified (Plan v5 §3E).
 * Never includes full routing/account numbers — only masked last-4!
 */
export async function sendBankChangeFraudAlerts(
  env: Env,
  db: D1DatabaseSession | D1Database,
  options: {
    actionLabel: "added" | "updated" | "disabled";
    profileName: string;
    bankName: string;
    accountLast4: string;
    investorEmail: string | null;
    actorEmail: string;
    coolingOffUntil: string;
  }
): Promise<void> {
  const [firm, { results: admins }] = await Promise.all([
    db
      .prepare("SELECT firm_name, sender_email, sender_name FROM firm_settings WHERE id = 'default'")
      .first<{ firm_name: string | null; sender_email: string | null; sender_name: string | null }>(),
    db
      .prepare("SELECT email FROM users WHERE role = 'sponsor_admin' AND is_active = 1")
      .all<{ email: string }>(),
  ]);

  if (!firm?.sender_email) return;

  const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
  const recipients = new Set<string>();
  if (options.investorEmail) recipients.add(options.investorEmail.toLowerCase());
  for (const a of admins) {
    if (a.email) recipients.add(a.email.toLowerCase());
  }

  const subject = `${firmName}: Security alert — Bank account ${options.actionLabel} for ${options.profileName}`;
  const text = [
    `Payout bank details were ${options.actionLabel} for investor profile "${options.profileName}".`,
    `Bank: ${options.bankName} (ending in ${options.accountLast4})`,
    `Changed by: ${options.actorEmail}`,
    `Payout Hold: Payouts to this account are held until sponsor verification is completed and the cooling-off period expires (${options.coolingOffUntil}).`,
    "",
    "If you did not authorize this change, contact your sponsor administrator immediately.",
  ].join("\n");
  const html = `<p><strong>Security Alert:</strong> Payout bank details were ${escapeHtmlText(
    options.actionLabel
  )} for investor profile <strong>${escapeHtmlText(options.profileName)}</strong>.</p><ul><li>Bank: ${escapeHtmlText(
    options.bankName
  )} (ending in ${escapeHtmlText(options.accountLast4)})</li><li>Changed by: ${escapeHtmlText(
    options.actorEmail
  )}</li><li>Payout Hold: Held until sponsor verification AND cooling-off expiry (${escapeHtmlText(
    options.coolingOffUntil
  )})</li></ul><p>If you did not authorize this change, contact your sponsor administrator immediately.</p>`;

  await Promise.all(
    Array.from(recipients).map((toEmail) =>
      sendDirectTransactionalEmail(env, {
        fromEmail: firm.sender_email,
        fromName: firm.sender_name ?? firmName,
        toEmail,
        subject,
        text,
        html,
      }).catch(() => {})
    )
  );
}
