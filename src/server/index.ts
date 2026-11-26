import { Hono } from "hono";
import { primaryDb } from "@server/db/primary";
import type { EmailQueueMessage, Env } from "@server/env";
import { applySecurityHeaders, securityHeadersMiddleware } from "@server/middleware/security-headers";
import { createAdminSecurityRoutes } from "@server/routes/admin-security";
import { createAuthRoutes } from "@server/routes/auth";
import { createBankAccountRoutes } from "@server/routes/bank-accounts";
import {
  createCapitalCallRoutes,
  createDistributionBatchRoutes,
} from "@server/routes/capital-calls";
import { createCrmRoutes } from "@server/routes/crm";
import {
  createPortalDealRoomRoutes,
  createPublicDealRoomRoutes,
  createSponsorDealRoomRoutes,
} from "@server/routes/deal-rooms";
import { createDocumentRoutes } from "@server/routes/documents";
import { createPublicEmailRoutes } from "@server/routes/email-public";
import { createLedgerRoutes } from "@server/routes/ledger";
import {
  createAdminMcpRoutes,
  createMcpEndpointRoute,
  createOAuthTokenRoute,
} from "@server/routes/mcp";
import { createPasskeyRoutes } from "@server/routes/passkeys";
import { createPortalRoutes } from "@server/routes/portal";
import { createSetupRoutes } from "@server/routes/setup";
import { createTaxRoutes } from "@server/routes/tax";
import { createUpdateRoutes } from "@server/routes/updates";
import { createWaterfallRoutes } from "@server/routes/waterfalls";
import { createWebhookRoutes } from "@server/routes/webhooks";
import { triggerAuditAnchor } from "@server/security/audit-client";
import { runOffsiteD1Backup } from "@server/security/backup-service";
import {
  processEmailDlqBatch,
  processEmailQueueBatch,
  runEmailMaintenanceCron,
} from "@server/security/email-service";
import { isRequestOnCanonicalDomain, validateCsrfRequest } from "@server/security/host-csrf";
import { handleInboundSubdomainEmail } from "@server/security/inbound-email";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { resolvePublicTurnstileSiteKey } from "@server/security/turnstile";

export { SecurityLimiter } from "@server/durable-objects/security-limiter";
export { AuditSequencer } from "@server/durable-objects/audit-sequencer";

export const app = new Hono<{ Bindings: Env; Variables: AppVariables }>();

app.use("*", securityHeadersMiddleware);

function renderKeyMismatchHtml(reason: string): Response {
  const escapedReason = reason
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CREInvestor — Encryption Key Recovery Required</title>
</head>
<body>
  <main>
    <h1>503 Service Unavailable — Encryption Key Mismatch</h1>
    <p>CREInvestor has failed closed to protect encrypted tax documents and investor PII.</p>
    <p><strong>Diagnostic:</strong> ${escapedReason}</p>
    <p>Administrator action: restore the matching <code>ENCRYPTION_MASTER_KEY</code> (and <code>ENCRYPTION_MASTER_KEY_PREVIOUS</code> during rotation) from your offline Recovery Kit using <code>npx wrangler secret bulk</code>, then reload.</p>
  </main>
</body>
</html>`;
  const response = new Response(html, {
    status: 503,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
  applySecurityHeaders(response.headers, false);
  return response;
}

// Canonical-host enforcement, pre-login 503 key-mismatch guard, fail-closed D1 check, and CSRF protection.
app.use("*", async (c, next) => {
  const url = new URL(c.req.url);
  const path = url.pathname;
  const isHealth = path === "/api/health";
  const isHealthOrStatus =
    isHealth || path === "/api/status" || path === "/.well-known/security.txt";

  let firm: {
    canonical_domain: string | null;
    setup_step: number;
  } | null = null;

  try {
    firm = await primaryDb(c.env.DB)
      .prepare("SELECT canonical_domain, setup_step FROM firm_settings WHERE id = 'default'")
      .first<{ canonical_domain: string | null; setup_step: number }>();
  } catch {
    if (isHealth) {
      await next();
      return;
    }
    // Fail CLOSED on D1 failure rather than skipping host/503/CSRF checks (L3).
    if (path.startsWith("/api/")) {
      return c.json({ error: "Database unavailable" }, 503);
    }
    return c.text("Service Unavailable", 503);
  }

  const setupCompleted = (firm?.setup_step ?? 0) >= 2;

  if (
    setupCompleted &&
    firm?.canonical_domain &&
    !isHealth &&
    !isRequestOnCanonicalDomain(c.req.raw, firm.canonical_domain, c.env)
  ) {
    if (path.startsWith("/api/")) {
      return c.json({ error: "Requests must target the configured canonical domain" }, 421);
    }
    return c.redirect(`https://${firm.canonical_domain}${path}`, 308);
  }

  if (!isHealthOrStatus && setupCompleted) {
    const keyState = await resolveKeyRingState(c.env);
    if (keyState.status === "key_mismatch") {
      if (path.startsWith("/api/")) {
        return c.json({ error: "encryption_key_mismatch", message: keyState.reason }, 503);
      }
      return renderKeyMismatchHtml(keyState.reason);
    }
  }

  if (path.startsWith("/api/")) {
    const csrf = validateCsrfRequest({
      request: c.req.raw,
      env: c.env,
      canonicalDomain: firm?.canonical_domain ?? null,
      setupCompleted,
    });
    if (!csrf.ok) {
      return c.json({ error: csrf.reason, code: "CSRF_REJECTED" }, 403);
    }
  }

  await next();
});

app.get("/.well-known/security.txt", async (c) => {
  try {
    const firm = await primaryDb(c.env.DB)
      .prepare(
        "SELECT canonical_domain, security_contact_email, security_txt_expires_at FROM firm_settings WHERE id = 'default'"
      )
      .first<{
        canonical_domain: string | null;
        security_contact_email: string | null;
        security_txt_expires_at: string | null;
      }>();

    // Never serve an unconfigured or expired security.txt (RFC 9116 - L8).
    const expiresMs = firm?.security_txt_expires_at ? Date.parse(firm.security_txt_expires_at) : NaN;
    if (!firm?.security_contact_email || Number.isNaN(expiresMs) || expiresMs <= Date.now()) {
      return new Response("Not Found", {
        status: 404,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    const lines = [
      `Contact: mailto:${firm.security_contact_email}`,
      `Expires: ${firm.security_txt_expires_at}`,
      "Preferred-Languages: en",
    ];
    if (firm.canonical_domain) {
      lines.push(`Canonical: https://${firm.canonical_domain}/.well-known/security.txt`);
    }

    return new Response(`${lines.join("\n")}\n`, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      },
    });
  } catch {
    return new Response("Not Found", {
      status: 404,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }
});

async function buildOAuthProtectedResourceMetadata(db: D1DatabaseSession | D1Database, reqUrl: string) {
  const firm = await db
    .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
    .first<{ canonical_domain: string | null }>()
    .catch(() => null);
  const origin = firm?.canonical_domain ? `https://${firm.canonical_domain}` : new URL(reqUrl).origin;
  return {
    resource: `${origin}/api/mcp`,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: ["read:offerings", "read:crm_summary", "read:updates", "read:ledger_summary"],
    resource_documentation: `${origin}/`,
  };
}

// RFC 9728 §3.1 path-scoped protected resource metadata matching `https://<origin>/api/mcp`
app.get("/.well-known/oauth-protected-resource/api/mcp", async (c) => {
  return c.json(await buildOAuthProtectedResourceMetadata(primaryDb(c.env.DB), c.req.url));
});

// Root fallback for clients discovering `/.well-known/oauth-protected-resource`
app.get("/.well-known/oauth-protected-resource", async (c) => {
  return c.json(await buildOAuthProtectedResourceMetadata(primaryDb(c.env.DB), c.req.url));
});

// RFC 8414 OAuth 2.1 Authorization Server Metadata (PKCE S256)
app.get("/.well-known/oauth-authorization-server", async (c) => {
  const firm = await primaryDb(c.env.DB)
    .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
    .first<{ canonical_domain: string | null }>()
    .catch(() => null);
  const origin = firm?.canonical_domain ? `https://${firm.canonical_domain}` : new URL(c.req.url).origin;
  return c.json({
    issuer: origin,
    authorization_endpoint: `${origin}/api/oauth/authorize`,
    token_endpoint: `${origin}/api/oauth/token`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["read:offerings", "read:crm_summary", "read:updates", "read:ledger_summary"],
  });
});

app.get("/api/health", enforceManifestPolicy("GET /api/health"), async (c) => {
  try {
    const row = await primaryDb(c.env.DB)
      .prepare("SELECT value FROM system_meta WHERE key = ?1")
      .bind("schema_version")
      .first<{ value: string }>();

    return c.json({
      status: "ok",
      app: "creinvestor",
      database: "ok",
      schemaVersion: row?.value ?? "uninitialized",
    });
  } catch {
    return c.json(
      {
        status: "degraded",
        app: "creinvestor",
        database: "error",
      },
      503
    );
  }
});

app.get("/api/status", enforceManifestPolicy("GET /api/status"), async (c) => {
  const db = primaryDb(c.env.DB);
  const [firm, keyState] = await Promise.all([
    db
      .prepare(
        `SELECT canonical_domain, firm_name, branding_primary_color, setup_step, setup_recovery_confirmed_at, turnstile_site_key
         FROM firm_settings WHERE id = 'default'`
      )
      .first<{
        canonical_domain: string | null;
        firm_name: string | null;
        branding_primary_color: string | null;
        setup_step: number;
        setup_recovery_confirmed_at: string | null;
        turnstile_site_key: string | null;
      }>(),
    resolveKeyRingState(c.env),
  ]);

  // Public status never decrypts turnstile_secret_key_enc!
  const turnstileSiteKey = resolvePublicTurnstileSiteKey(c.env, firm?.turnstile_site_key ?? null);

  return c.json({
    setupStep: firm?.setup_step ?? 0,
    setupCompleted: (firm?.setup_step ?? 0) >= 2,
    recoveryKitConfirmed: Boolean(firm?.setup_recovery_confirmed_at),
    canonicalDomain: firm?.canonical_domain ?? null,
    firmName: firm?.firm_name ?? "CREInvestor",
    brandingPrimaryColor: firm?.branding_primary_color ?? "#10b981",
    keyStatus: keyState.status,
    keyWarning: keyState.status === "ok" ? keyState.warning ?? null : null,
    turnstileSiteKey,
  });
});

app.route("/api/setup", createSetupRoutes());
app.route("/api/auth/passkeys", createPasskeyRoutes());
app.route("/api/auth", createAuthRoutes());
app.route("/api/admin/security", createAdminSecurityRoutes());
app.route("/api/crm", createCrmRoutes());
app.route("/api/ledger", createLedgerRoutes());
app.route("/api/updates", createUpdateRoutes());
app.route("/api/email", createPublicEmailRoutes());
app.route("/api/documents", createDocumentRoutes());
app.route("/api/tax", createTaxRoutes());
app.route("/api/bank-accounts", createBankAccountRoutes());
app.route("/api/deal-rooms", createSponsorDealRoomRoutes());
app.route("/api/public/deal-rooms", createPublicDealRoomRoutes());
app.route("/api/portal/deal-rooms", createPortalDealRoomRoutes());
app.route("/api/waterfalls", createWaterfallRoutes());
app.route("/api/capital-calls", createCapitalCallRoutes());
app.route("/api/distributions/batches", createDistributionBatchRoutes());
app.route("/api/admin/mcp", createAdminMcpRoutes());
app.route("/api/oauth", createOAuthTokenRoute());
app.route("/api/mcp", createMcpEndpointRoute());
app.route("/api/webhooks", createWebhookRoutes());
app.route("/api/portal", createPortalRoutes());

app.all("/api/*", (c) => {
  return c.json({ error: "Not found" }, 404);
});

app.all("*", async (c) => {
  if (c.env.ASSETS) {
    const assetResponse = await c.env.ASSETS.fetch(c.req.raw);
    const response = new Response(assetResponse.body, assetResponse);
    applySecurityHeaders(response.headers, false);
    return response;
  }

  return c.text("Not Found", 404);
});

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },

  async queue(batch: MessageBatch<EmailQueueMessage>, env: Env): Promise<void> {
    if (batch.queue.endsWith("-dlq")) {
      await processEmailDlqBatch(batch, env);
      return;
    }
    await processEmailQueueBatch(batch, env);
  },

  async scheduled(
    controller: ScheduledController,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<void> {
    // M2: Branch strictly on cron expression so 03:00 daily trigger never overlaps hourly email maintenance!
    if (controller.cron === "0 3 * * *") {
      // Daily 03:00 UTC job: paged-SELECT JSONL off-site D1 compliance copy to locked R2 (`backups/YYYY-MM-DD/<runId>/`).
      await runOffsiteD1Backup(env, "cron").catch(() => {});
      return;
    }

    const db = primaryDb(env.DB);
    const nowIso = new Date().toISOString();

    await db.batch([
      db
        .prepare(
          "DELETE FROM sessions WHERE absolute_expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?2)"
        )
        .bind(nowIso, new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString()),
      db.prepare("DELETE FROM auth_tokens WHERE expires_at < ?1").bind(nowIso),
      db
        .prepare("DELETE FROM investor_invites WHERE accepted_at IS NULL AND expires_at < ?1")
        .bind(nowIso),
      db.prepare("DELETE FROM webauthn_challenges WHERE expires_at < ?1").bind(nowIso),
      db.prepare("DELETE FROM oauth_mcp_auth_codes WHERE expires_at < ?1").bind(nowIso),
      db
        .prepare("DELETE FROM email_change_requests WHERE completed_at IS NULL AND expires_at < ?1")
        .bind(nowIso),
    ]);

    await runEmailMaintenanceCron(env).catch(() => {});
    await triggerAuditAnchor(env).catch(() => {});
  },

  async email(
    message: ForwardableEmailMessage,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<void> {
    await handleInboundSubdomainEmail(message, env);
  },
} satisfies ExportedHandler<Env, EmailQueueMessage>;
