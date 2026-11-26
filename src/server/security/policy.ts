import type { Context, MiddlewareHandler } from "hono";
import { routePath } from "hono/route";
import { decodeAndValidateSecretToken, timingSafeEqualBytes } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import type { Env } from "@server/env";
import {
  STEP_UP_VALID_MS,
  isInternalSponsorRole,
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
  | "step_up_sponsor_any"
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

  // Authentication, Step-Up, Sessions, Passkeys & Dual-Confirmed Email Changes
  "POST /api/auth/login": "public",
  "POST /api/auth/mfa/verify": "authenticated_allow_pending_mfa",
  "POST /api/auth/logout": "authenticated_allow_pending_mfa",
  "GET /api/auth/me": "authenticated_allow_pending_mfa",
  "POST /api/auth/step-up/request-email-otp": "authenticated",
  "POST /api/auth/step-up/verify": "authenticated",
  "POST /api/auth/recovery-codes/regenerate": "step_up_authenticated",
  "POST /api/auth/password-reset/request": "public",
  "POST /api/auth/password-reset/confirm": "public",
  "GET /api/auth/sessions": "authenticated",
  "DELETE /api/auth/sessions/:id": "authenticated",
  "POST /api/auth/sessions/revoke-others": "authenticated",
  "POST /api/auth/email-change/request": "step_up_authenticated",
  "POST /api/auth/email-change/confirm": "public",
  "GET /api/auth/passkeys": "authenticated",
  "POST /api/auth/passkeys/register/options": "step_up_authenticated",
  "POST /api/auth/passkeys/register/verify": "step_up_authenticated",
  "DELETE /api/auth/passkeys/:id": "step_up_authenticated",
  "POST /api/auth/passkeys/login/options": "public",
  "POST /api/auth/passkeys/login/verify": "public",
  "POST /api/auth/passkeys/step-up/options": "authenticated_allow_pending_mfa",
  "POST /api/auth/passkeys/step-up/verify": "authenticated_allow_pending_mfa",

  // Admin Security & Key Rotation
  "GET /api/admin/security/audit-logs": "sponsor_admin",
  "PATCH /api/admin/security/settings": "step_up_sponsor_admin",
  "POST /api/admin/security/email/test": "sponsor_admin",
  "GET /api/admin/security/backups": "sponsor_admin",
  "POST /api/admin/security/backups/run": "step_up_sponsor_admin",
  "POST /api/admin/security/users/:id/email-change": "step_up_sponsor_admin",
  "POST /api/admin/security/users/:id/reset-passkeys": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/register": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/activate": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/reencrypt": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/finalize": "step_up_sponsor_admin",
  "POST /api/admin/security/key-rotation/cancel": "step_up_sponsor_admin",

  // LP Portal Onboarding Invites (Commit 5)
  "POST /api/crm/contacts/:id/invite": "sponsor_any",
  "POST /api/auth/invite/lookup": "public",
  "POST /api/auth/invite/accept": "public",

  // Investor Updates, Email Unsubscribe & Preference Center (Commit 5)
  "GET /api/updates": "sponsor_any",
  "POST /api/updates": "sponsor_any",
  "PATCH /api/updates/:id": "sponsor_any",
  "POST /api/updates/:id/publish": "sponsor_any",
  "GET /api/updates/:id/deliveries": "sponsor_any",
  "POST /api/email/unsubscribe/:token": "public",
  "GET /api/email/unsubscribe/:token": "public",
  "POST /api/email/preferences/lookup": "public",
  "POST /api/email/preferences/update": "public",

  // Encrypted General Documents (Commit 5)
  "GET /api/documents": "sponsor_any",
  "POST /api/documents": "sponsor_any",
  "GET /api/documents/:id/download": "authenticated",
  "DELETE /api/documents/:id": "sponsor_admin",

  // K-1 Tax Center (Commit 6)
  "POST /api/tax/match-candidates": "sponsor_any",
  "GET /api/tax/documents": "sponsor_any",
  "POST /api/tax/documents": "sponsor_any",
  "POST /api/tax/documents/:id/notify": "sponsor_any",
  "DELETE /api/tax/documents/:id": "sponsor_admin",
  "GET /api/tax/tracker": "sponsor_any",
  "PUT /api/tax/expectations": "sponsor_any",
  "GET /api/tax/requests": "sponsor_any",
  "PATCH /api/tax/requests/:id": "sponsor_any",

  // Bank Accounts & Payout Fraud Controls (Commit 7, enforced in Commit 9)
  "GET /api/bank-accounts": "authenticated",
  "POST /api/bank-accounts": "step_up_authenticated",
  "PATCH /api/bank-accounts/:id": "step_up_authenticated",
  "DELETE /api/bank-accounts/:id": "step_up_authenticated",
  "POST /api/bank-accounts/:id/verify": "step_up_sponsor_admin",
  "POST /api/bank-accounts/:id/reveal": "step_up_sponsor_admin",

  // Full LP Portal (Commit 5 + Commit 6 + Commit 7)
  "GET /api/portal/updates": "authenticated",
  "GET /api/portal/documents": "authenticated",
  "GET /api/portal/tax-documents": "authenticated",
  "POST /api/portal/tax-requests": "authenticated",
  "GET /api/portal/fmv-letter": "authenticated",
  "GET /api/portal/investments": "authenticated",
  "GET /api/portal/distributions": "authenticated",
  "GET /api/portal/distributions/export.csv": "authenticated",
  "GET /api/portal/profiles": "authenticated",
  "PATCH /api/portal/profiles/:id": "step_up_authenticated",
  "GET /api/portal/profiles/:id/shares": "authenticated",
  "POST /api/portal/profiles/:id/shares": "step_up_authenticated",
  "DELETE /api/portal/profiles/:id/shares/:shareId": "authenticated",
  "POST /api/portal/contact-sponsor": "authenticated",

  // Deal Rooms, Soft Commitments & Offering Insights (Commit 8)
  "GET /api/deal-rooms": "sponsor_any",
  "GET /api/deal-rooms/:offeringId": "sponsor_any",
  "PUT /api/deal-rooms/:offeringId": "sponsor_admin",
  "POST /api/deal-rooms/:offeringId/tabs": "sponsor_admin",
  "PATCH /api/deal-rooms/:offeringId/tabs/:tabId": "sponsor_admin",
  "DELETE /api/deal-rooms/:offeringId/tabs/:tabId": "sponsor_admin",
  "POST /api/deal-rooms/:offeringId/gallery": "sponsor_admin",
  "DELETE /api/deal-rooms/:offeringId/gallery/:galleryId": "sponsor_admin",
  "GET /api/deal-rooms/:offeringId/gallery/:galleryId/image": "authenticated",
  "POST /api/deal-rooms/:offeringId/documents": "sponsor_admin",
  "DELETE /api/deal-rooms/:offeringId/documents/:docLinkId": "sponsor_admin",
  "GET /api/deal-rooms/:offeringId/access": "sponsor_any",
  "POST /api/deal-rooms/:offeringId/access": "sponsor_admin",
  "DELETE /api/deal-rooms/:offeringId/access/:accessId": "sponsor_admin",
  "GET /api/deal-rooms/:offeringId/soft-commitments": "sponsor_any",
  "PATCH /api/deal-rooms/:offeringId/soft-commitments/:commitmentId": "sponsor_admin",
  "GET /api/deal-rooms/:offeringId/insights": "sponsor_any",
  "GET /api/public/deal-rooms": "public",
  "GET /api/public/deal-rooms/:slug": "public",
  "GET /api/public/deal-rooms/:slug/gallery/:galleryId": "public",
  "POST /api/public/deal-rooms/:slug/interest": "public",
  "POST /api/public/deal-rooms/:slug/views": "public",
  "GET /api/portal/deal-rooms": "authenticated",
  "GET /api/portal/deal-rooms/:slug": "authenticated",
  "POST /api/portal/deal-rooms/:offeringId/soft-commitments": "authenticated",
  "DELETE /api/portal/deal-rooms/:offeringId/soft-commitments/:commitmentId": "authenticated",
  "POST /api/portal/deal-rooms/:offeringId/views": "authenticated",
  "POST /api/portal/deal-rooms/:offeringId/survey": "authenticated",

  // Multi-Tier Waterfalls, Capital Calls & Distribution Batches (Commit 9)
  "GET /api/waterfalls/models": "sponsor_any",
  "POST /api/waterfalls/models": "sponsor_admin",
  "GET /api/waterfalls/runs": "sponsor_any",
  "POST /api/waterfalls/runs": "sponsor_admin",
  "GET /api/waterfalls/runs/:runId": "sponsor_any",
  "POST /api/waterfalls/runs/:runId/finalize": "step_up_sponsor_admin",
  "GET /api/waterfalls/runs/:runId/export.csv": "sponsor_any",
  "GET /api/capital-calls": "sponsor_any",
  "POST /api/capital-calls": "sponsor_admin",
  "GET /api/capital-calls/:id": "sponsor_any",
  "POST /api/capital-calls/:id/items/:itemId/fund": "sponsor_admin",
  "GET /api/distributions/batches": "sponsor_any",
  "POST /api/distributions/batches": "sponsor_admin",
  "GET /api/distributions/batches/:id": "sponsor_any",
  "POST /api/distributions/batches/:id/execute": "step_up_sponsor_admin",
  "POST /api/distributions/batches/:id/items/:itemId/release": "step_up_sponsor_admin",

  // Scoped Read-Only OAuth 2.1 PKCE MCP & Signed CRM Webhooks (Commit 9)
  "GET /api/admin/mcp/tokens": "step_up_sponsor_admin",
  "POST /api/admin/mcp/tokens": "step_up_sponsor_admin",
  "POST /api/admin/mcp/authorize": "step_up_sponsor_admin",
  "DELETE /api/admin/mcp/tokens/:id": "step_up_sponsor_admin",
  "GET /api/oauth/authorize": "step_up_sponsor_admin",
  "POST /api/oauth/authorize": "step_up_sponsor_admin",
  "POST /api/oauth/token": "public",
  "POST /api/mcp": "public",
  "GET /api/webhooks": "sponsor_admin",
  "POST /api/webhooks": "step_up_sponsor_admin",
  "PATCH /api/webhooks/:id": "step_up_sponsor_admin",
  "DELETE /api/webhooks/:id": "step_up_sponsor_admin",
  "POST /api/webhooks/:id/test": "step_up_sponsor_admin",
  "GET /api/webhooks/:id/deliveries": "sponsor_admin",

  // Investor CRM (Commit 4)
  "GET /api/crm/contacts": "sponsor_any",
  "POST /api/crm/contacts": "sponsor_any",
  "GET /api/crm/contacts/export.csv": "sponsor_any",
  "POST /api/crm/contacts/import-csv": "sponsor_any",
  "GET /api/crm/contacts/:id": "sponsor_any",
  "PATCH /api/crm/contacts/:id": "sponsor_any",
  "DELETE /api/crm/contacts/:id": "sponsor_admin",
  "POST /api/crm/contacts/:id/profiles": "sponsor_any",
  "GET /api/crm/profiles": "sponsor_any",
  "PATCH /api/crm/profiles/:id": "step_up_sponsor_any",
  "PUT /api/crm/profiles/:id/tax-id": "step_up_sponsor_admin",
  "POST /api/crm/profiles/:id/reveal-tax-id": "step_up_sponsor_admin",
  "POST /api/crm/profiles/:id/shares": "sponsor_admin",
  "DELETE /api/crm/profiles/:id/shares/:shareId": "sponsor_admin",
  "POST /api/crm/contacts/:id/accreditations": "sponsor_any",
  "PATCH /api/crm/accreditations/:id": "sponsor_any",
  "GET /api/crm/tags": "sponsor_any",
  "POST /api/crm/tags": "sponsor_any",
  "DELETE /api/crm/tags/:id": "sponsor_admin",
  "GET /api/crm/pipelines": "sponsor_any",
  "POST /api/crm/pipelines": "sponsor_admin",
  "POST /api/crm/pipelines/:id/entries": "sponsor_any",
  "PATCH /api/crm/pipeline-entries/:id": "sponsor_any",
  "DELETE /api/crm/pipeline-entries/:id": "sponsor_any",
  "GET /api/crm/tasks": "sponsor_any",
  "POST /api/crm/tasks": "sponsor_any",
  "PATCH /api/crm/tasks/:id": "sponsor_any",
  "GET /api/crm/contacts/:id/activities": "sponsor_any",
  "POST /api/crm/contacts/:id/activities": "sponsor_any",

  // Core Offerings & Holdings/Transactions Ledger (Commit 4)
  "GET /api/ledger/offerings": "sponsor_any",
  "POST /api/ledger/offerings": "sponsor_admin",
  "PATCH /api/ledger/offerings/:id": "sponsor_admin",
  "POST /api/ledger/offerings/:id/classes": "sponsor_admin",
  "GET /api/ledger/holdings": "sponsor_any",
  "POST /api/ledger/holdings": "sponsor_any",
  "PATCH /api/ledger/holdings/:id": "sponsor_any",
  "GET /api/ledger/transactions": "sponsor_any",
  "POST /api/ledger/transactions": "sponsor_any",
  "PATCH /api/ledger/transactions/:id": "sponsor_admin",
  "GET /api/ledger/transactions/export.csv": "sponsor_any",
  "POST /api/ledger/transactions/import-csv": "sponsor_any",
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

    if (
      (policy === "sponsor_any" || policy === "step_up_sponsor_any") &&
      !isInternalSponsorRole(principal.role)
    ) {
      return c.json({ error: "Forbidden" }, 403);
    }

    if (
      (policy === "sponsor_admin" || policy === "step_up_sponsor_admin") &&
      principal.role !== "sponsor_admin"
    ) {
      return c.json({ error: "Sponsor admin privileges required" }, 403);
    }

    if (
      policy === "step_up_authenticated" ||
      policy === "step_up_sponsor_any" ||
      policy === "step_up_sponsor_admin"
    ) {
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
