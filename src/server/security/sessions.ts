import { encodeBase64, encodeHex, randomBytes, type KeyRing } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { sha256Hex } from "./totp";
import { isVerifiedLocalhost } from "./turnstile";

export const SESSION_COOKIE_NAME_PROD = "__Host-cre_session";
export const SESSION_COOKIE_NAME_LOCAL_HTTP = "cre_session";
export const SESSION_IDLE_MS = 30 * 60 * 1000; // 30 minutes
export const SESSION_ABSOLUTE_MS = 12 * 60 * 60 * 1000; // 12 hours
export const PENDING_MFA_SESSION_MS = 10 * 60 * 1000; // 10 minutes max for pending-MFA session (H1)
export const MAX_PENDING_MFA_ATTEMPTS = 5; // Cap pending-MFA attempts per session (H1)
export const STEP_UP_VALID_MS = 15 * 60 * 1000; // 15 minutes
export const LAST_SEEN_THROTTLE_MS = 5 * 60 * 1000; // 5 minutes

export type UserRole = "sponsor_admin" | "sponsor_member" | "co_sponsor" | "investor";
export type StepUpMethod = "totp" | "email_otp" | "passkey";

export interface AuthenticatedPrincipal {
  sessionId: string;
  userId: string;
  email: string;
  fullName: string;
  role: UserRole;
  totpEnabled: boolean;
  totpLockedAt: string | null;
  passkeyCount: number;
  mfaVerifiedAt: string | null;
  mfaAttempts: number;
  stepUpVerifiedAt: string | null;
  stepUpMethod: StepUpMethod | null;
  absoluteExpiresAt: string;
}

/** Any sponsor-affiliated role that requires mandatory TOTP MFA on sign-in. */
export function isSponsorRole(role: UserRole): boolean {
  return role === "sponsor_admin" || role === "sponsor_member" || role === "co_sponsor";
}

/** Internal firm sponsor roles with firm-wide CRM/ledger access (explicitly excludes external `co_sponsor` — M2). */
export function isInternalSponsorRole(role: UserRole): boolean {
  return role === "sponsor_admin" || role === "sponsor_member";
}

function getCookieName(request: Request, env: Env): string {
  const isLocalHttp =
    isVerifiedLocalhost(request, env) && new URL(request.url).protocol === "http:";
  return isLocalHttp ? SESSION_COOKIE_NAME_LOCAL_HTTP : SESSION_COOKIE_NAME_PROD;
}

export function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) {
      try {
        return decodeURIComponent(part.slice(eq + 1).trim());
      } catch {
        // Malformed percent-encoding returns null rather than throwing 500.
        return null;
      }
    }
  }
  return null;
}

export function buildSessionSetCookie(
  rawToken: string,
  request: Request,
  env: Env,
  maxAgeSeconds: number
): string {
  const cookieName = getCookieName(request, env);
  const secureFlag = cookieName === SESSION_COOKIE_NAME_PROD ? "; Secure" : "";
  return `${cookieName}=${encodeURIComponent(rawToken)}; Path=/; HttpOnly${secureFlag}; SameSite=Lax; Max-Age=${Math.max(1, maxAgeSeconds)}`;
}

export function buildClearSessionCookie(request: Request, env: Env): string {
  const cookieName = getCookieName(request, env);
  const secureFlag = cookieName === SESSION_COOKIE_NAME_PROD ? "; Secure" : "";
  return `${cookieName}=; Path=/; HttpOnly${secureFlag}; SameSite=Lax; Max-Age=0`;
}

export function generateOpaqueToken(): string {
  return encodeBase64(randomBytes(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Keyed HMAC-SHA256 IP hash (prevents brute-forcing all 2^32 IPv4 addresses on D1 dump — L12).
 */
export async function computeKeyedIpHash(ip: string, ring: KeyRing | null): Promise<string | null> {
  if (!ip) return null;
  if (ring) {
    const sig = await crypto.subtle.sign(
      "HMAC",
      ring.active().getAuditChainKey(),
      utf8Encode(`creinvestor/v1/ip-hash|${ip}`)
    );
    return encodeHex(new Uint8Array(sig));
  }
  // Pre-setup fallback uses per-call salted hash (not linkable offline).
  return sha256Hex(`ephemeral:${encodeHex(randomBytes(16))}:${ip}`);
}

export async function createSession(options: {
  env: Env;
  userId: string;
  request: Request;
  ring: KeyRing | null;
  mfaVerified: boolean;
  stepUpMethod?: StepUpMethod | null;
  /** Preserves original absolute expiry across post-MFA rotations so step-ups cannot extend sessions forever (L2). */
  preserveAbsoluteExpiresAt?: string | null;
}): Promise<{ sessionId: string; rawToken: string; setCookie: string }> {
  const db = primaryDb(options.env.DB);
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  let idleMs: number;
  let absMs: number;
  if (!options.mfaVerified) {
    idleMs = nowMs + PENDING_MFA_SESSION_MS;
    absMs = nowMs + PENDING_MFA_SESSION_MS;
  } else {
    const preserved = options.preserveAbsoluteExpiresAt
      ? Date.parse(options.preserveAbsoluteExpiresAt)
      : Number.NaN;
    absMs =
      !Number.isNaN(preserved) && preserved > nowMs
        ? Math.min(preserved, nowMs + SESSION_ABSOLUTE_MS)
        : nowMs + SESSION_ABSOLUTE_MS;
    idleMs = Math.min(absMs, nowMs + SESSION_IDLE_MS);
  }

  const sessionId = crypto.randomUUID();
  const rawToken = generateOpaqueToken();
  const tokenHash = await sha256Hex(`session:${rawToken}`);
  const ip = options.request.headers.get("CF-Connecting-IP") ?? "";
  const ipHash = await computeKeyedIpHash(ip, options.ring);
  const ua = (options.request.headers.get("User-Agent") ?? "").slice(0, 200) || null;

  await db
    .prepare(
      `INSERT INTO sessions
       (id, user_id, token_hash, mfa_verified_at, mfa_attempts, step_up_verified_at, step_up_method, ip_hash, user_agent, last_seen_at, idle_expires_at, absolute_expires_at, created_at)
       VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`
    )
    .bind(
      sessionId,
      options.userId,
      tokenHash,
      options.mfaVerified ? nowIso : null,
      options.stepUpMethod ? nowIso : null,
      options.stepUpMethod ?? null,
      ipHash,
      ua,
      nowIso,
      new Date(idleMs).toISOString(),
      new Date(absMs).toISOString(),
      nowIso
    )
    .run();

  const maxAgeSeconds = Math.max(1, Math.floor((absMs - nowMs) / 1000));
  return {
    sessionId,
    rawToken,
    setCookie: buildSessionSetCookie(rawToken, options.request, options.env, maxAgeSeconds),
  };
}

export async function rotateSession(options: {
  env: Env;
  oldSessionId: string;
  userId: string;
  request: Request;
  ring: KeyRing | null;
  mfaVerified: boolean;
  stepUpMethod?: StepUpMethod | null;
  preserveAbsoluteExpiresAt?: string | null;
}): Promise<{ sessionId: string; rawToken: string; setCookie: string }> {
  const db = primaryDb(options.env.DB);
  const nowIso = new Date().toISOString();
  await db
    .prepare("UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
    .bind(nowIso, options.oldSessionId)
    .run();
  return createSession(options);
}

export async function revokeSession(env: Env, sessionId: string): Promise<void> {
  const db = primaryDb(env.DB);
  await db
    .prepare("UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
    .bind(new Date().toISOString(), sessionId)
    .run();
}

export async function revokeAllUserSessions(env: Env, userId: string): Promise<void> {
  const db = primaryDb(env.DB);
  await db
    .prepare("UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL")
    .bind(new Date().toISOString(), userId)
    .run();
}

export async function loadSessionPrincipal(
  env: Env,
  request: Request
): Promise<AuthenticatedPrincipal | null> {
  const cookieName = getCookieName(request, env);
  const rawToken = parseCookieValue(request.headers.get("Cookie"), cookieName);
  if (!rawToken) return null;

  const tokenHash = await sha256Hex(`session:${rawToken}`);
  const db = primaryDb(env.DB);
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const row = await db
    .prepare(
      `SELECT
         s.id AS session_id,
         s.user_id,
         s.mfa_verified_at,
         s.mfa_attempts,
         s.step_up_verified_at,
         s.step_up_method,
         s.last_seen_at,
         s.idle_expires_at,
         s.absolute_expires_at,
         s.revoked_at,
         u.email,
         u.full_name,
         u.role,
         u.totp_enabled,
         u.totp_locked_at,
         u.passkey_count,
         u.is_active
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?1`
    )
    .bind(tokenHash)
    .first<{
      session_id: string;
      user_id: string;
      mfa_verified_at: string | null;
      mfa_attempts: number;
      step_up_verified_at: string | null;
      step_up_method: StepUpMethod | null;
      last_seen_at: string;
      idle_expires_at: string;
      absolute_expires_at: string;
      revoked_at: string | null;
      email: string;
      full_name: string;
      role: UserRole;
      totp_enabled: number;
      totp_locked_at: string | null;
      passkey_count: number;
      is_active: number;
    }>();

  if (!row || row.revoked_at !== null || row.is_active !== 1) {
    return null;
  }

  const idleExp = Date.parse(row.idle_expires_at);
  const absExp = Date.parse(row.absolute_expires_at);
  if (Number.isNaN(idleExp) || Number.isNaN(absExp) || nowMs >= idleExp || nowMs >= absExp) {
    return null;
  }

  const lastSeenMs = Date.parse(row.last_seen_at);
  if (Number.isNaN(lastSeenMs) || nowMs - lastSeenMs >= LAST_SEEN_THROTTLE_MS) {
    const nextIdleIso = new Date(Math.min(absExp, nowMs + SESSION_IDLE_MS)).toISOString();
    await db
      .prepare("UPDATE sessions SET last_seen_at = ?1, idle_expires_at = ?2 WHERE id = ?3")
      .bind(nowIso, nextIdleIso, row.session_id)
      .run();
  }

  return {
    sessionId: row.session_id,
    userId: row.user_id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    totpEnabled: row.totp_enabled === 1,
    totpLockedAt: row.totp_locked_at,
    passkeyCount: row.passkey_count,
    mfaVerifiedAt: row.mfa_verified_at,
    mfaAttempts: row.mfa_attempts,
    stepUpVerifiedAt: row.step_up_verified_at,
    stepUpMethod: row.step_up_method,
    absoluteExpiresAt: row.absolute_expires_at,
  };
}
