import { Hono } from "hono";
import { z } from "zod";
import { CONTENT_SECURITY_POLICY } from "@shared/security-headers";
import { encodeBase64, timingSafeEqualBytes, utf8Encode } from "@server/crypto/encoding";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import type { RateLimitCheckResponse } from "@server/durable-objects/security-limiter";
import { appendAuditLog } from "@server/security/audit-client";
import { escapeHtmlText } from "@server/security/html-sanitize";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { generateOpaqueToken } from "@server/security/sessions";
import { sha256Hex } from "@server/security/totp";

/**
 * Strictly read-only OAuth MCP scopes (Plan v5 §4 Commit 9).
 * NEVER grants access to TINs (`tax_id_enc`), bank accounts (`bank_accounts`), tax documents, or write mutations!
 */
export const ALLOWED_MCP_SCOPES = [
  "read:offerings",
  "read:crm_summary",
  "read:updates",
  "read:ledger_summary",
] as const;

export type McpScope = (typeof ALLOWED_MCP_SCOPES)[number];

const createTokenSchema = z.object({
  name: z.string().trim().min(2).max(120),
  scopes: z.array(z.enum(ALLOWED_MCP_SCOPES)).min(1).max(ALLOWED_MCP_SCOPES.length),
  expiresInDays: z.number().int().min(1).max(365).default(90),
});

const createAuthCodeSchema = z.object({
  clientId: z.string().trim().min(2).max(120),
  clientName: z.string().trim().min(2).max(120),
  redirectUri: z.string().url().max(500),
  scopes: z.array(z.enum(ALLOWED_MCP_SCOPES)).min(1).max(ALLOWED_MCP_SCOPES.length),
  codeChallenge: z.string().regex(/^[A-Za-z0-9_-]{43,128}$/, "Invalid PKCE S256 code_challenge"),
  codeChallengeMethod: z.literal("S256"),
});

async function computePkceS256Challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", utf8Encode(verifier) as unknown as BufferSource);
  return encodeBase64(new Uint8Array(digest))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function resolveCanonicalOrigin(db: D1DatabaseSession | D1Database, reqUrl: string): Promise<string> {
  const firm = await db
    .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
    .first<{ canonical_domain: string | null }>()
    .catch(() => null);
  return firm?.canonical_domain ? `https://${firm.canonical_domain}` : new URL(reqUrl).origin;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS: Array<{
  name: string;
  requiredScope: McpScope;
  description: string;
  inputSchema: Record<string, unknown>;
}> = [
  {
    name: "list_offerings",
    requiredScope: "read:offerings",
    description:
      "Read-only list of CRE offerings with status, Reg D rule, target raise, and aggregate committed/funded totals (no investor PII).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_updates",
    requiredScope: "read:updates",
    description: "Read-only list of published investor update titles, offering names, and publish dates.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_crm_summary",
    requiredScope: "read:crm_summary",
    description:
      "Read-only aggregate CRM metrics (contact counts by status, accreditation counts, tag counts). Strictly excludes TINs, bank details, and raw investor PII.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_ledger_summary",
    requiredScope: "read:ledger_summary",
    description:
      "Read-only aggregate committed, funded, and posted distribution totals grouped by offering (no individual investor PII or bank data).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

// ─────────────────────────────── ADMIN MCP TOKEN MANAGEMENT (/api/admin/mcp) ───────────────────────────────

export function createAdminMcpRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get("/tokens", enforceManifestPolicy("GET /api/admin/mcp/tokens"), async (c) => {
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT id, name, token_prefix, scopes_json, expires_at, last_used_at, revoked_at, created_at
         FROM oauth_mcp_tokens
         ORDER BY created_at DESC LIMIT 100`
      )
      .all<{ scopes_json: string; [key: string]: unknown }>();

    return c.json({
      tokens: results.map((r) => ({
        ...r,
        scopes: JSON.parse(r.scopes_json) as McpScope[],
      })),
    });
  });

  router.post("/tokens", enforceManifestPolicy("POST /api/admin/mcp/tokens"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createTokenSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid MCP token payload", details: parsed.error.flatten() }, 400);
    }

    const uniqueScopes = [...new Set(parsed.data.scopes)];
    const rawToken = `cre_mcp_${generateOpaqueToken()}`;
    const tokenHash = await sha256Hex(`mcp_bearer:${rawToken}`);
    const tokenPrefix = rawToken.slice(0, 14);
    const id = crypto.randomUUID();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + parsed.data.expiresInDays * 24 * 3600 * 1000).toISOString();

    const db = primaryDb(c.env.DB);
    await db
      .prepare(
        `INSERT INTO oauth_mcp_tokens (
           id, name, token_prefix, token_hash, scopes_json, created_by_user_id, expires_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
      )
      .bind(
        id,
        parsed.data.name,
        tokenPrefix,
        tokenHash,
        JSON.stringify(uniqueScopes),
        principal.userId,
        expiresIso,
        nowIso
      )
      .run();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "mcp.token_created",
      targetType: "oauth_mcp_token",
      targetId: id,
      metadata: { name: parsed.data.name, scopes: uniqueScopes, expiresAt: expiresIso },
    });

    // Plaintext Bearer token is returned ONCE on creation and never stored!
    return c.json(
      {
        ok: true,
        id,
        token: rawToken,
        tokenPrefix,
        scopes: uniqueScopes,
        expiresAt: expiresIso,
      },
      201
    );
  });

  router.delete("/tokens/:id", enforceManifestPolicy("DELETE /api/admin/mcp/tokens/:id"), async (c) => {
    const principal = c.get("principal")!;
    const id = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const nowIso = new Date().toISOString();

    const res = await db
      .prepare("UPDATE oauth_mcp_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
      .bind(nowIso, id)
      .run();
    if ((res.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "Active MCP token not found" }, 404);
    }

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "mcp.token_revoked",
      targetType: "oauth_mcp_token",
      targetId: id,
      metadata: null,
    });

    return c.json({ ok: true });
  });

  // OAuth 2.1 Authorization Code + PKCE (S256) approval endpoint (step_up_sponsor_admin)
  router.post("/authorize", enforceManifestPolicy("POST /api/admin/mcp/authorize"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createAuthCodeSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid OAuth 2.1 authorization payload", details: parsed.error.flatten() }, 400);
    }

    const redirectParsed = new URL(parsed.data.redirectUri);
    const isLoopback =
      redirectParsed.hostname === "localhost" || redirectParsed.hostname === "127.0.0.1";
    if (redirectParsed.protocol !== "https:" && !(redirectParsed.protocol === "http:" && isLoopback)) {
      return c.json({ error: "redirectUri must use https:// (or http://localhost for native MCP clients)" }, 400);
    }

    const uniqueScopes = [...new Set(parsed.data.scopes)];
    const rawCode = `cre_code_${generateOpaqueToken()}`;
    const codeHash = await sha256Hex(`mcp_oauth_code:${rawCode}`);
    const id = crypto.randomUUID();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + 5 * 60 * 1000).toISOString(); // 5-minute single-use OAuth code

    const db = primaryDb(c.env.DB);
    await db
      .prepare(
        `INSERT INTO oauth_mcp_auth_codes (
           id, code_hash, client_id, client_name, redirect_uri, scopes_json,
           code_challenge, code_challenge_method, created_by_user_id, expires_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'S256', ?8, ?9, ?10)`
      )
      .bind(
        id,
        codeHash,
        parsed.data.clientId,
        parsed.data.clientName,
        parsed.data.redirectUri,
        JSON.stringify(uniqueScopes),
        parsed.data.codeChallenge,
        principal.userId,
        expiresIso,
        nowIso
      )
      .run();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "mcp.oauth_code_issued",
      targetType: "oauth_mcp_auth_code",
      targetId: id,
      metadata: { clientId: parsed.data.clientId, scopes: uniqueScopes },
    });

    return c.json(
      {
        ok: true,
        code: rawCode,
        expiresIn: 300,
        scopes: uniqueScopes,
      },
      201
    );
  });

  return router;
}

// ─────────────────────────────── OAUTH 2.1 PKCE AUTHORIZE & TOKEN (/api/oauth/*) ───────────────────────────────

function parseOAuthRedirectUri(raw: string): URL | null {
  try {
    const parsed = new URL(raw.trim());
    const isLoopback = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    if (parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopback)) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function parseAllowedScopeList(rawScope: string): McpScope[] | null {
  const parts = rawScope
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return null;
  const allowedSet = new Set<string>(ALLOWED_MCP_SCOPES);
  const unique: McpScope[] = [];
  for (const p of parts) {
    if (!allowedSet.has(p)) return null;
    if (!unique.includes(p as McpScope)) unique.push(p as McpScope);
  }
  return unique;
}

export function createOAuthTokenRoute(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // Standard OAuth 2.1 browser authorization endpoint (GET /api/oauth/authorize, step_up_sponsor_admin)
  router.get("/authorize", enforceManifestPolicy("GET /api/oauth/authorize"), async (c) => {
    const url = new URL(c.req.url);
    const responseType = url.searchParams.get("response_type") ?? "";
    const clientId = (url.searchParams.get("client_id") ?? "").trim();
    const redirectUriRaw = url.searchParams.get("redirect_uri") ?? "";
    const scopeRaw = url.searchParams.get("scope") ?? "read:offerings";
    const codeChallenge = (url.searchParams.get("code_challenge") ?? "").trim();
    const codeChallengeMethod = url.searchParams.get("code_challenge_method") ?? "";
    const state = (url.searchParams.get("state") ?? "").slice(0, 512);

    const redirectParsed = parseOAuthRedirectUri(redirectUriRaw);
    const scopes = parseAllowedScopeList(scopeRaw);
    if (
      responseType !== "code" ||
      clientId.length < 2 ||
      clientId.length > 120 ||
      !redirectParsed ||
      !scopes ||
      codeChallengeMethod !== "S256" ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)
    ) {
      return c.json({ error: "invalid_request", error_description: "Invalid OAuth 2.1 PKCE parameters" }, 400);
    }

    const scopeHtml = scopes.map((s) => `<li><code>${escapeHtmlText(s)}</code></li>`).join("");
    const consentCsp = CONTENT_SECURITY_POLICY.replace(
      "form-action 'self'",
      `form-action 'self' ${redirectParsed.origin}`
    );
    // Strict-CSP-clean consent form (zero inline JS/CSS, multipart/form-data passes CSRF guard,
    // form-action allows redirecting the auth code exclusively to the validated redirect_uri origin).
    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CREInvestor — Authorize Read-Only MCP Client</title>
</head>
<body>
  <main>
    <h1>Authorize Read-Only MCP Access</h1>
    <p>Client <strong>${escapeHtmlText(clientId)}</strong> requests read-only access to:</p>
    <ul>${scopeHtml}</ul>
    <p>Redirect destination: <strong><code>${escapeHtmlText(redirectParsed.origin)}</code></strong> (<code>${escapeHtmlText(redirectParsed.pathname)}</code>)</p>
    <p>No TINs, bank details, tax documents, or write mutations are ever exposed.</p>
    <form method="POST" action="/api/oauth/authorize" enctype="multipart/form-data">
      <input type="hidden" name="client_id" value="${escapeHtmlText(clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtmlText(redirectParsed.toString())}" />
      <input type="hidden" name="scope" value="${escapeHtmlText(scopes.join(" "))}" />
      <input type="hidden" name="code_challenge" value="${escapeHtmlText(codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="S256" />
      <input type="hidden" name="state" value="${escapeHtmlText(state)}" />
      <button type="submit" name="decision" value="approve">Approve Read-Only Access</button>
      <button type="submit" name="decision" value="deny">Deny</button>
    </form>
  </main>
</body>
</html>`;

    return new Response(html, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": consentCsp,
        "Cache-Control": "no-store",
      },
    });
  });

  // Consent submission -> mints single-use PKCE auth code and 302 redirects to redirect_uri?code=...&state=...
  router.post("/authorize", enforceManifestPolicy("POST /api/oauth/authorize"), async (c) => {
    const principal = c.get("principal")!;
    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    let clientId = "";
    let redirectUriRaw = "";
    let scopeRaw = "";
    let codeChallenge = "";
    let codeChallengeMethod = "";
    let state = "";
    let decision = "approve";

    if (contentType.startsWith("multipart/form-data")) {
      const form = await c.req.formData();
      clientId = String(form.get("client_id") ?? "").trim();
      redirectUriRaw = String(form.get("redirect_uri") ?? "").trim();
      scopeRaw = String(form.get("scope") ?? "").trim();
      codeChallenge = String(form.get("code_challenge") ?? "").trim();
      codeChallengeMethod = String(form.get("code_challenge_method") ?? "").trim();
      state = String(form.get("state") ?? "").slice(0, 512);
      decision = String(form.get("decision") ?? "approve").trim();
    } else {
      const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
      clientId = typeof body?.client_id === "string" ? body.client_id.trim() : "";
      redirectUriRaw = typeof body?.redirect_uri === "string" ? body.redirect_uri.trim() : "";
      scopeRaw = typeof body?.scope === "string" ? body.scope.trim() : "";
      codeChallenge = typeof body?.code_challenge === "string" ? body.code_challenge.trim() : "";
      codeChallengeMethod = typeof body?.code_challenge_method === "string" ? body.code_challenge_method.trim() : "";
      state = typeof body?.state === "string" ? body.state.slice(0, 512) : "";
      decision = typeof body?.decision === "string" ? body.decision.trim() : "approve";
    }

    const redirectParsed = parseOAuthRedirectUri(redirectUriRaw);
    const scopes = parseAllowedScopeList(scopeRaw);
    if (
      clientId.length < 2 ||
      clientId.length > 120 ||
      !redirectParsed ||
      !scopes ||
      codeChallengeMethod !== "S256" ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)
    ) {
      return c.json({ error: "invalid_request" }, 400);
    }

    if (decision !== "approve") {
      redirectParsed.searchParams.set("error", "access_denied");
      if (state) redirectParsed.searchParams.set("state", state);
      return c.redirect(redirectParsed.toString(), 302);
    }

    const rawCode = `cre_code_${generateOpaqueToken()}`;
    const codeHash = await sha256Hex(`mcp_oauth_code:${rawCode}`);
    const id = crypto.randomUUID();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + 5 * 60 * 1000).toISOString();

    const db = primaryDb(c.env.DB);
    await db
      .prepare(
        `INSERT INTO oauth_mcp_auth_codes (
           id, code_hash, client_id, client_name, redirect_uri, scopes_json,
           code_challenge, code_challenge_method, created_by_user_id, expires_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'S256', ?8, ?9, ?10)`
      )
      .bind(
        id,
        codeHash,
        clientId,
        clientId,
        redirectParsed.toString(),
        JSON.stringify(scopes),
        codeChallenge,
        principal.userId,
        expiresIso,
        nowIso
      )
      .run();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "mcp.oauth_code_issued",
      targetType: "oauth_mcp_auth_code",
      targetId: id,
      metadata: { clientId, scopes },
    });

    redirectParsed.searchParams.set("code", rawCode);
    if (state) redirectParsed.searchParams.set("state", state);
    return c.redirect(redirectParsed.toString(), 302);
  });

  router.post("/token", enforceManifestPolicy("POST /api/oauth/token"), async (c) => {
    if (c.req.header("Cookie")) {
      return c.json({ error: "invalid_request", error_description: "Cookies are not permitted on token endpoint" }, 400);
    }

    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    let grantType = "";
    let code = "";
    let redirectUri = "";
    let clientId = "";
    let codeVerifier = "";

    if (contentType.startsWith("application/x-www-form-urlencoded")) {
      const form = new URLSearchParams(await c.req.text());
      grantType = form.get("grant_type") ?? "";
      code = form.get("code") ?? "";
      redirectUri = form.get("redirect_uri") ?? "";
      clientId = form.get("client_id") ?? "";
      codeVerifier = form.get("code_verifier") ?? "";
    } else {
      const body = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
      grantType = typeof body?.grant_type === "string" ? body.grant_type : "";
      code = typeof body?.code === "string" ? body.code : "";
      redirectUri = typeof body?.redirect_uri === "string" ? body.redirect_uri : "";
      clientId = typeof body?.client_id === "string" ? body.client_id : "";
      codeVerifier = typeof body?.code_verifier === "string" ? body.code_verifier : "";
    }

    if (grantType !== "authorization_code") {
      return c.json({ error: "unsupported_grant_type" }, 400);
    }
    if (!code || !redirectUri || !clientId || !/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
      return c.json({ error: "invalid_request", error_description: "Missing required PKCE authorization_code fields" }, 400);
    }

    const db = primaryDb(c.env.DB);
    const codeHash = await sha256Hex(`mcp_oauth_code:${code}`);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    const row = await db
      .prepare(
        `SELECT id, client_id, client_name, redirect_uri, scopes_json, code_challenge,
                created_by_user_id, expires_at, consumed_at
         FROM oauth_mcp_auth_codes
         WHERE code_hash = ?1`
      )
      .bind(codeHash)
      .first<{
        id: string;
        client_id: string;
        client_name: string;
        redirect_uri: string;
        scopes_json: string;
        code_challenge: string;
        created_by_user_id: string;
        expires_at: string;
        consumed_at: string | null;
      }>();

    if (!row || row.consumed_at !== null || row.expires_at <= nowIso) {
      return c.json({ error: "invalid_grant", error_description: "Authorization code is invalid, expired, or already used" }, 400);
    }
    if (row.client_id !== clientId || row.redirect_uri !== redirectUri) {
      return c.json({ error: "invalid_grant", error_description: "client_id or redirect_uri mismatch" }, 400);
    }

    const computedChallenge = await computePkceS256Challenge(codeVerifier);
    if (!timingSafeEqualBytes(utf8Encode(computedChallenge), utf8Encode(row.code_challenge))) {
      return c.json({ error: "invalid_grant", error_description: "PKCE code_verifier verification failed" }, 400);
    }

    const rawToken = `cre_mcp_${generateOpaqueToken()}`;
    const tokenHash = await sha256Hex(`mcp_bearer:${rawToken}`);
    const tokenPrefix = rawToken.slice(0, 14);
    const tokenId = crypto.randomUUID();
    const ttlSeconds = 30 * 24 * 3600; // 30 days
    const expiresIso = new Date(nowMs + ttlSeconds * 1000).toISOString();

    // Atomically consume the single-use auth code and mint the scoped Bearer token in one batch!
    const batchRes = await db.batch([
      db
        .prepare(
          `UPDATE oauth_mcp_auth_codes
           SET consumed_at = ?1
           WHERE id = ?2 AND consumed_at IS NULL AND expires_at > ?1`
        )
        .bind(nowIso, row.id),
      db
        .prepare(
          `INSERT INTO oauth_mcp_tokens (
             id, name, token_prefix, token_hash, scopes_json, created_by_user_id, expires_at, created_at
           )
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
           WHERE EXISTS (SELECT 1 FROM oauth_mcp_auth_codes WHERE id = ?9 AND consumed_at = ?8)`
        )
        .bind(
          tokenId,
          `${row.client_name} (OAuth PKCE)`,
          tokenPrefix,
          tokenHash,
          row.scopes_json,
          row.created_by_user_id,
          expiresIso,
          nowIso,
          row.id
        ),
    ]);

    if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "invalid_grant", error_description: "Authorization code was already consumed" }, 400);
    }

    const scopes = JSON.parse(row.scopes_json) as McpScope[];
    await appendAuditLog(c.env, {
      actorId: row.created_by_user_id,
      actorRole: "oauth_client",
      action: "mcp.oauth_token_exchanged",
      targetType: "oauth_mcp_token",
      targetId: tokenId,
      metadata: { clientId: row.client_id, scopes },
    });

    return c.json(
      {
        access_token: rawToken,
        token_type: "Bearer",
        expires_in: ttlSeconds,
        scope: scopes.join(" "),
      },
      200,
      { "Cache-Control": "no-store", Pragma: "no-cache" }
    );
  });

  return router;
}

// ─────────────────────────────── OAUTH-PROTECTED READ-ONLY MCP ENDPOINT (/api/mcp) ───────────────────────────────

export function createMcpEndpointRoute(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.post("/", enforceManifestPolicy("POST /api/mcp"), async (c) => {
    const db = primaryDb(c.env.DB);
    const origin = await resolveCanonicalOrigin(db, c.req.url);
    const resourceMetadataUrl = `${origin}/.well-known/oauth-protected-resource/api/mcp`;

    // Strictly authenticate ONLY via OAuth Bearer token (never session cookies!)
    if (c.req.header("Cookie")) {
      return c.json(
        { error: "MCP endpoint does not accept browser cookie authentication" },
        401,
        { "WWW-Authenticate": `Bearer realm="CREInvestor MCP", resource_metadata="${resourceMetadataUrl}"` }
      );
    }
    const authHeader = c.req.header("Authorization") ?? "";
    const bearerMatch = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
    if (!bearerMatch?.[1]) {
      return c.json(
        { error: "Missing OAuth Bearer token" },
        401,
        { "WWW-Authenticate": `Bearer realm="CREInvestor MCP", resource_metadata="${resourceMetadataUrl}"` }
      );
    }

    const tokenHash = await sha256Hex(`mcp_bearer:${bearerMatch[1]}`);
    const nowIso = new Date().toISOString();
    const tokenRow = await db
      .prepare(
        `SELECT id, name, scopes_json, expires_at, revoked_at
         FROM oauth_mcp_tokens
         WHERE token_hash = ?1`
      )
      .bind(tokenHash)
      .first<{
        id: string;
        name: string;
        scopes_json: string;
        expires_at: string;
        revoked_at: string | null;
      }>();

    if (!tokenRow || tokenRow.revoked_at !== null || tokenRow.expires_at <= nowIso) {
      return c.json(
        { error: "Invalid, expired, or revoked OAuth Bearer token" },
        401,
        {
          "WWW-Authenticate": `Bearer realm="CREInvestor MCP", error="invalid_token", resource_metadata="${resourceMetadataUrl}"`,
        }
      );
    }

    // Per-token rate limit via SecurityLimiter DO
    const limiter = c.env.SECURITY_LIMITER.get(c.env.SECURITY_LIMITER.idFromName(`mcp:${tokenRow.id}`));
    const rate = (await (
      await limiter.fetch("https://limiter/hit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ windowMs: 60_000, softLimit: 60, maxDelayMs: 30_000 }),
      })
    ).json()) as RateLimitCheckResponse;
    if (!rate.allowed) {
      return c.json({ error: "MCP rate limit exceeded" }, 429);
    }

    await db
      .prepare("UPDATE oauth_mcp_tokens SET last_used_at = ?1 WHERE id = ?2")
      .bind(nowIso, tokenRow.id)
      .run()
      .catch(() => {});

    const grantedScopes = new Set(JSON.parse(tokenRow.scopes_json) as McpScope[]);
    const rpc = (await c.req.json().catch(() => null)) as JsonRpcRequest | null;
    if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return c.json(
        { jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } },
        400
      );
    }

    const id = rpc.id ?? null;

    // JSON-RPC 2.0 notifications (e.g. `notifications/initialized`) return 202 Accepted with empty body (Nit #2).
    if (rpc.method.startsWith("notifications/") && (rpc.id === undefined || rpc.id === null)) {
      return new Response(null, { status: 202 });
    }

    if (rpc.method === "ping") {
      return c.json({ jsonrpc: "2.0", id, result: {} });
    }

    if (rpc.method === "initialize") {
      return c.json({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          serverInfo: { name: "creinvestor-readonly-mcp", version: "1.0.0" },
          capabilities: { tools: {} },
        },
      });
    }

    if (rpc.method === "tools/list") {
      return c.json({
        jsonrpc: "2.0",
        id,
        result: {
          tools: MCP_TOOLS.filter((t) => grantedScopes.has(t.requiredScope)).map((t) => ({
            name: t.name,
            description: t.description,
            inputSchema: t.inputSchema,
          })),
        },
      });
    }

    if (rpc.method === "tools/call") {
      const toolName = typeof rpc.params?.name === "string" ? rpc.params.name : "";
      const toolDef = MCP_TOOLS.find((t) => t.name === toolName);
      if (!toolDef) {
        return c.json({
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown or unsupported read-only tool: ${toolName}` },
        });
      }
      if (!grantedScopes.has(toolDef.requiredScope)) {
        return c.json(
          {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32003,
              message: `Insufficient scope: requires '${toolDef.requiredScope}'`,
            },
          },
          403
        );
      }

      let payload: unknown;
      if (toolName === "list_offerings") {
        const { results } = await db
          .prepare(
            `SELECT o.id, o.name, o.slug, o.asset_type, o.location, o.status, o.offering_rule,
                    o.target_raise_cents, o.minimum_investment_cents,
                    COALESCE((SELECT SUM(h.committed_cents) FROM holdings h WHERE h.offering_id = o.id AND h.status IN ('committed', 'active')), 0) AS total_committed_cents,
                    COALESCE((SELECT SUM(h.funded_cents) FROM holdings h WHERE h.offering_id = o.id AND h.status IN ('committed', 'active')), 0) AS total_funded_cents
             FROM offerings o ORDER BY o.created_at DESC LIMIT 100`
          )
          .all();
        payload = { offerings: results };
      } else if (toolName === "list_updates") {
        const { results } = await db
          .prepare(
            `SELECT u.id, u.title, u.audience_type, u.published_at, o.name AS offering_name
             FROM investor_updates u
             LEFT JOIN offerings o ON o.id = u.offering_id
             WHERE u.status = 'published'
             ORDER BY u.published_at DESC LIMIT 100`
          )
          .all();
        payload = { updates: results };
      } else if (toolName === "get_crm_summary") {
        // Strictly aggregate counts ONLY — ZERO TINs, bank numbers, emails, names, or tax documents!
        const [byStatus, byAcc, tagCounts] = await Promise.all([
          db
            .prepare("SELECT status, COUNT(*) AS count FROM contacts WHERE status != 'archived' GROUP BY status")
            .all(),
          db.prepare("SELECT status, COUNT(*) AS count FROM accreditations GROUP BY status").all(),
          db
            .prepare(
              `SELECT t.name, COUNT(ct.contact_id) AS contact_count
               FROM tags t LEFT JOIN contact_tags ct ON ct.tag_id = t.id
               GROUP BY t.id, t.name ORDER BY t.name ASC`
            )
            .all(),
        ]);
        payload = {
          contactsByStatus: byStatus.results,
          accreditationsByStatus: byAcc.results,
          tags: tagCounts.results,
        };
      } else {
        // get_ledger_summary
        const { results } = await db
          .prepare(
            `SELECT o.id AS offering_id, o.name AS offering_name,
                    COUNT(DISTINCT h.id) AS active_holding_count,
                    COALESCE(SUM(h.committed_cents), 0) AS total_committed_cents,
                    COALESCE(SUM(h.funded_cents), 0) AS total_funded_cents,
                    COALESCE((
                      SELECT SUM(t.amount_cents) FROM transactions t
                      INNER JOIN holdings h2 ON h2.id = t.holding_id
                      WHERE h2.offering_id = o.id AND t.status = 'posted'
                        AND t.tx_type IN ('distribution', 'return_of_capital')
                    ), 0) AS total_distributions_cents
             FROM offerings o
             LEFT JOIN holdings h ON h.offering_id = o.id AND h.status IN ('committed', 'active')
             GROUP BY o.id, o.name
             ORDER BY o.name ASC LIMIT 100`
          )
          .all();
        payload = { ledgerSummary: results };
      }

      return c.json({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload) }],
        },
      });
    }

    return c.json({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${rpc.method}` },
    });
  });

  return router;
}
