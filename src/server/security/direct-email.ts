import type { Env } from "@server/env";

export interface DirectEmailResult {
  sent: boolean;
  code?: "OK" | "SENDER_NOT_CONFIGURED" | "SENDER_DOMAIN_NOT_AVAILABLE" | "SEND_FAILED";
}

/** Strips CR/LF and control chars to prevent email header injection (L11). */
export function sanitizeEmailHeaderText(value: string): string {
  return value.replace(/[\r\n\x00-\x1f\x7f]/g, " ").trim();
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function sendDirectTransactionalEmail(
  env: Env,
  options: {
    fromEmail: string | null;
    fromName: string | null;
    toEmail: string;
    subject: string;
    text: string;
    html: string;
  }
): Promise<DirectEmailResult> {
  if (!options.fromEmail) {
    return { sent: false, code: "SENDER_NOT_CONFIGURED" };
  }
  if (!env.EMAIL || typeof env.EMAIL.send !== "function") {
    return { sent: false, code: "SENDER_DOMAIN_NOT_AVAILABLE" };
  }
  const cleanFromEmail = sanitizeEmailHeaderText(options.fromEmail);
  const cleanFromName = options.fromName ? sanitizeEmailHeaderText(options.fromName) : null;
  const cleanSubject = sanitizeEmailHeaderText(options.subject);

  try {
    await env.EMAIL.send({
      from: cleanFromName ? { email: cleanFromEmail, name: cleanFromName } : cleanFromEmail,
      to: sanitizeEmailHeaderText(options.toEmail),
      subject: cleanSubject,
      text: options.text,
      html: options.html,
    });
    return { sent: true, code: "OK" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.includes("E_SENDER_DOMAIN_NOT_AVAILABLE")) {
      return { sent: false, code: "SENDER_DOMAIN_NOT_AVAILABLE" };
    }
    return { sent: false, code: "SEND_FAILED" };
  }
}

export function buildEmailOtpTemplate(options: {
  firmName: string;
  code: string;
  expiresMinutes: number;
}): { subject: string; text: string; html: string } {
  const safeFirmHeader = sanitizeEmailHeaderText(options.firmName);
  const safeFirmHtml = escapeHtml(safeFirmHeader);
  return {
    subject: `${safeFirmHeader}: Security verification code`,
    text: `Your ${safeFirmHeader} verification code is: ${options.code}\n\nThis code expires in ${options.expiresMinutes} minutes. If you did not request it, secure your account immediately.`,
    html: `<p>Your <strong>${safeFirmHtml}</strong> verification code is:</p><p style="font-size:24px;font-weight:bold;letter-spacing:4px;">${escapeHtml(options.code)}</p><p>This code expires in ${options.expiresMinutes} minutes. If you did not request it, secure your account immediately.</p>`,
  };
}

export function buildPasswordResetTemplate(options: {
  firmName: string;
  canonicalDomain: string;
  rawToken: string;
  expiresMinutes: number;
}): { subject: string; text: string; html: string } {
  const safeFirmHeader = sanitizeEmailHeaderText(options.firmName);
  const safeFirmHtml = escapeHtml(safeFirmHeader);
  // Fragment (#token=...) keeps reset tokens out of server request URLs & Workers Logs.
  const resetUrl = `https://${options.canonicalDomain}/reset-password#token=${encodeURIComponent(
    options.rawToken
  )}`;
  return {
    subject: `${safeFirmHeader}: Password reset request`,
    text: `A password reset was requested for your ${safeFirmHeader} account.\n\nOpen this link to set a new password (valid for ${options.expiresMinutes} minutes):\n${resetUrl}\n\nNote: Resetting your password does not disable enrolled MFA (TOTP or Passkeys).`,
    html: `<p>A password reset was requested for your <strong>${safeFirmHtml}</strong> account.</p><p><a href="${escapeHtml(resetUrl)}">Reset your password</a> (valid for ${options.expiresMinutes} minutes).</p><p>Note: Resetting your password does not disable enrolled MFA (TOTP or Passkeys).</p>`,
  };
}

export function buildPasswordChangedAlertTemplate(options: {
  firmName: string;
}): { subject: string; text: string; html: string } {
  const safeFirmHeader = sanitizeEmailHeaderText(options.firmName);
  const safeFirmHtml = escapeHtml(safeFirmHeader);
  return {
    subject: `${safeFirmHeader}: Your password was changed`,
    text: `Your ${safeFirmHeader} password was just updated and all active sessions were signed out. If you did not perform this change, contact your administrator immediately.`,
    html: `<p>Your <strong>${safeFirmHtml}</strong> password was just updated and all active sessions were signed out.</p><p>If you did not perform this change, contact your administrator immediately.</p>`,
  };
}

export function buildTotpLockedAlertTemplate(options: {
  firmName: string;
}): { subject: string; text: string; html: string } {
  const safeFirmHeader = sanitizeEmailHeaderText(options.firmName);
  const safeFirmHtml = escapeHtml(safeFirmHeader);
  return {
    subject: `${safeFirmHeader}: Security alert — TOTP MFA locked after repeated failed attempts`,
    text: `TOTP authenticator verification on your ${safeFirmHeader} account was locked after repeated failed attempts. Sign in with one of your single-use recovery codes to unlock it and change your password immediately.`,
    html: `<p>TOTP authenticator verification on your <strong>${safeFirmHtml}</strong> account was locked after repeated failed attempts.</p><p>Sign in with one of your single-use recovery codes to unlock it and change your password immediately.</p>`,
  };
}
