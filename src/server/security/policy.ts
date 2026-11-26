import type { Context, MiddlewareHandler } from "hono";
import { routePath } from "hono/route";
import { decodeAndValidateSecretToken, timingSafeEqualBytes } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import type { Env } from "@server/env";
import {
  STEP_UP_VALID_MS,
  isSponsorRole,
  loadSessionPrincipal,
  type AuthenticatedPrincipal,
  type StepUpMethod,
} from "./sessions";

export type RoutePolicy =
  | "public"
  | "setup_token"
  | "authenticated_allow_pending_mfa"
  | "authenticated"
  | "step_up_authenticated"
  | "sponsor_any"
  | "sponsor_admin"
  | "step_up_sponsor_admin";

export interface AppVariables {
  principal: AuthenticatedPrincipal | null;
}

/**
 * Single-source-of-truth policy manifest covering EVERY registered `/api/*` route.
 * Enforced centrally by `enforceRoutePolicyMiddleware` (default-deny for any undeclared route!).
 */
export const ROUTE_POLICIES: Readonly<Record<string, RoutePolicy>> = Object.freeze({
  "GET /api/health": "public",
  "GET /api/status": "public",

  // First-Run Setup Wizard (centrally gated by validated 32-byte SETUP_TOKEN)
  "POST /api/setup/domain": "setup_token",
  "POST /api/setup/verify-recovery-kit": "setup_token",
  "POST /api/setup/init-totp": "setup_token",
  "POST /api/setup/complete": "setup_token",

  // Authentication & Step-Up
  "POST /api/auth/login": "public",
  "POST /api/auth/mfa/verify": "authenticated_allow_pending_mfa",
  "POST /api/auth/logout": "authenticated_allow_pending_mfa",
  "GET /api/auth/me": "authenticated_allow_pending_mfa",
  "POST /api/auth/step-up/request-email-otp": "authenticated",
  "POST /api/auth/step-up/verify": "authenticated",
  "POST /api/auth/recovery-codes/regenerate": "step_up_authenticated",
  "POST /api/auth/password-reset/request": "public",
  "POST /api/auth/password-reset/confirm": "public",

  // Admin Security & Key Rotation
  "GET /api/admin/security/audit-logs": "sponsor_admin",
  "PATCH /api/admin/security/settings": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/register": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/activate": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/reencrypt": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/finalize": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/cancel": "step_up_sponsor_admin",
});

export function allowedStepUpMethods(principal: {
  totpEnabled: boolean;
  passkeyCount: number;
}): StepUpMethod[] {
  const strong: StepUpMethod[] = [];
  if (principal.passkeyCount > 0) strong.push("passkey");
  if (principal.totpEnabled) strong.push("totp");
  if (strong.length > 0) {
    return strong;
  }
  return ["email_otp"];
}

export function hasValidStepUp(principal: AuthenticatedPrincipal, nowMs = Date.now()): boolean {
  if (!principal.stepUpVerifiedAt || !principal.stepUpMethod) {
    return false;
  }
  const verifiedMs = Date.parse(principal.stepUpVerifiedAt);
  if (Number.isNaN(verifiedMs) || nowMs - verifiedMs > STEP_UP_VALID_MS) {
    return false;
  }
  const allowed = allowedStepUpMethods(principal);
  return allowed.includes(principal.stepUpMethod);
}

export function hasSatisfiedPrimaryMfa(principal: AuthenticatedPrincipal): boolean {
  const requiresMfa =
    isSponsorRole(principal.role) || principal.totpEnabled || principal.passkeyCount > 0;
  if (!requiresMfa) {
    return true;
  }
  return principal.mfaVerifiedAt !== null;
}

export async function verifySetupTokenFromRequest(
  c: Context<{ Bindings: Env; Variables: AppVariables }>
): Promise<{ ok: true } | { ok: false; status: 400 | 401 | 403 | 503; error: string }> {
  const configured = c.env.SETUP_TOKEN;
  if (!configured) {
    return {
      ok: false,
      status: 503,
      error: "Setup is disabled because SETUP_TOKEN is not configured",
    };
  }
  try {
    decodeAndValidateSecretToken(configured, "SETUP_TOKEN");
  } catch {
    return {
      ok: false,
      status: 503,
      error: "Setup is disabled because SETUP_TOKEN does not meet 32-byte random key requirements",
    };
  }

  let provided = c.req.header("X-Setup-Token");
  if (!provided) {
    try {
      const cloned = (await c.req.raw.clone().json()) as { setupToken?: unknown } | null;
      if (cloned && typeof cloned.setupToken === "string") {
        provided = cloned.setupToken;
      }
    } catch {
      return { ok: false, status: 400, error: "Invalid JSON payload" };
    }
  }

  if (!provided || provided.length === 0) {
    return { ok: false, status: 401, error: "Missing setup token" };
  }
  if (!timingSafeEqualBytes(utf8Encode(provided), utf8Encode(configured))) {
    return { ok: false, status: 403, error: "Invalid setup token" };
  }
  return { ok: true };
}

/**
 * Resolves and enforces the policy for the matched route directly from `ROUTE_POLICIES` (M7).
 * Guarantees zero drift between manifest declaration and actual runtime enforcement.
 */
export function enforceManifestPolicy(
  routeKey: keyof typeof ROUTE_POLICIES
): MiddlewareHandler<{ Bindings: Env; Variables: AppVariables }> {
  const policy = ROUTE_POLICIES[routeKey];
  if (!policy) {
    throw new Error(`Undeclared route policy at startup: ${routeKey}`);
  }

  return async (c, next) => {
    // Strictly require matched routePath to equal declared routeKey (prevents wrong-key drift - L-e).
    const actualKey = `${c.req.method.toUpperCase()} ${routePath(c)}`;
    if (actualKey !== routeKey) {
      return c.json({ error: "Access policy mismatch for route" }, 403);
    }

    if (policy === "public") {
      c.set("principal", null);
      await next();
      return;
    }

    if (policy === "setup_token") {
      c.set("principal", null);
      const tokenCheck = await verifySetupTokenFromRequest(c);
      if (!tokenCheck.ok) {
        return c.json({ error: tokenCheck.error }, tokenCheck.status);
      }
      await next();
      return;
    }

    const principal = await loadSessionPrincipal(c.env, c.req.raw);
    if (!principal) {
      return c.json({ error: "Authentication required" }, 401);
    }

    c.set("principal", principal);

    if (policy === "authenticated_allow_pending_mfa") {
      await next();
      return;
    }

    if (!hasSatisfiedPrimaryMfa(principal)) {
      return c.json({ error: "MFA verification required", code: "MFA_REQUIRED" }, 403);
    }

    if (policy === "sponsor_any" && !isSponsorRole(principal.role)) {
      return c.json({ error: "Forbidden" }, 403);
    }

    if (
      (policy === "sponsor_admin" || policy === "step_up_sponsor_admin") &&
      principal.role !== "sponsor_admin"
    ) {
      return c.json({ error: "Sponsor admin privileges required" }, 403);
    }

    if (policy === "step_up_authenticated" || policy === "step_up_sponsor_admin") {
      if (!hasValidStepUp(principal)) {
        return c.json(
          {
            error: "Recent step-up verification required",
            code: "STEP_UP_REQUIRED",
            allowedMethods: allowedStepUpMethods(principal),
          },
          403
        );
      }
    }

    await next();
  };
}
