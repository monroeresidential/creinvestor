---
id: api-reference
title: API, OAuth 2.1 MCP & Webhook Reference
sidebar_position: 5
---

# API, OAuth 2.1 MCP & Webhook Reference

All REST endpoints are mounted under `/api/*` in `src/server/index.ts`, with strict policy enforcement declared in `src/server/security/policy.ts`.

## Core Route Groups

| Prefix | Router File | Description |
| --- | --- | --- |
| `/api/setup/*` | `routes/setup.ts` | Domain-first setup wizard (`domain`, `verify-recovery-kit`, `init-totp`, `complete`). |
| `/api/auth/*` & `/api/auth/passkeys/*` | `routes/auth.ts`, `routes/passkeys.ts` | Login, logout, TOTP MFA, strongest-factor step-up, password reset, invite onboarding, WebAuthn registration/login/step-up, active session revocation. |
| `/api/admin/security/*` | `routes/admin-security.ts` | Firm settings, audit log verification & anchoring, zero-downtime key rotation (`register`, `activate`, `reencrypt`, `finalize`, `cancel`), on-demand R2 backups. |
| `/api/crm/*` | `routes/crm.ts` | Contacts, CSV import/export, investor profiles, step-up TIN set/reveal, profile shares, accreditations, tags, pipelines, tasks, activities. |
| `/api/ledger/*` | `routes/ledger.ts` | Offerings, offering classes, holdings, pending/posted/voided transactions, ledger CSV import/export. |
| `/api/updates/*`, `/api/email/*`, `/api/documents/*` | `routes/updates.ts`, `routes/email-public.ts`, `routes/documents.ts` | Investor updates, RFC 8058 unsubscribe, preference center, encrypted document upload/preview/download/soft-delete. |
| `/api/tax/*` | `routes/tax.ts` | Bulk K-1 upload & confirmation, K-1 ready queue notices, tax requests, CPA views. |
| `/api/portal/*` & `/api/bank-accounts/*` | `routes/portal.ts`, `routes/bank-accounts.ts` | LP investments, distribution CSV, FMV letters, profile sharing, dual-confirmed email changes, encrypted bank CRUD & dual-control verify. |
| `/api/deal-rooms/*`, `/api/public/deal-rooms/*`, `/api/portal/deal-rooms/*` | `routes/deal-rooms.ts` | 506(b)/506(c) deal rooms, opt-in doc allowlist, encrypted galleries, custom tabs, access grants, soft commitments/waitlists, Offering Insights. |
| `/api/waterfalls/*`, `/api/capital-calls/*`, `/api/distributions/batches/*` | `routes/waterfalls.ts`, `routes/capital-calls.ts` | Versioned waterfall models, runs, immutable finalization, CPA CSV export, capital calls & funding, fraud-controlled distribution batches & hold release. |
| `/api/admin/mcp/*`, `/api/oauth/*`, `/api/mcp` | `routes/mcp.ts` | OAuth 2.1 PKCE authorize/token endpoints, admin token CRUD/revocation, read-only JSON-RPC 2.0 MCP server. |
| `/api/webhooks/*` | `routes/webhooks.ts` | Signed HTTPS webhook CRUD, test ping, delivery history. |

---

## OAuth 2.1 PKCE (`S256`) & Read-Only MCP Protocol

### Discovery Endpoints

- **RFC 9728 Protected Resource Metadata**: `GET /.well-known/oauth-protected-resource/api/mcp`
  ```json
  {
    "resource": "https://investors.yourfirm.com/api/mcp",
    "authorization_servers": ["https://investors.yourfirm.com"],
    "bearer_methods_supported": ["header"],
    "scopes_supported": ["read:offerings", "read:crm_summary", "read:updates", "read:ledger_summary"]
  }
  ```
- **RFC 8414 Authorization Server Metadata**: `GET /.well-known/oauth-authorization-server`
  - `authorization_endpoint`: `https://<domain>/api/oauth/authorize`
  - `token_endpoint`: `https://<domain>/api/oauth/token`
  - `code_challenge_methods_supported`: `["S256"]`

### Authorization & Token Exchange Flow

1. Client redirects sponsor admin to `GET /api/oauth/authorize?response_type=code&client_id=...&redirect_uri=...&scope=read:offerings&code_challenge=<S256>&code_challenge_method=S256&state=...`.
2. The consent page enforces `step_up_sponsor_admin`, displays the exact `redirect_uri` origin/path, and sets `Content-Security-Policy` with `form-action 'self' <redirect-origin>`.
3. Submitting the `multipart/form-data` form mints a single-use SHA-256 hashed 5-minute auth code (`oauth_mcp_auth_codes`) and returns `302` to `redirect_uri?code=...&state=...`.
4. Client exchanges the code via cookieless `POST /api/oauth/token` (`grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`). Constant-time `S256` verification atomically consumes the code and returns `{ access_token, token_type: "Bearer", expires_in, scope }`.

### Calling `POST /api/mcp`

- Must send `Authorization: Bearer <token>` and **must NOT** send a `Cookie` header (cookie-bearing requests are rejected with `401`).
- Unauthenticated `401` responses include `WWW-Authenticate: Bearer realm="CREInvestor MCP", resource_metadata="https://<domain>/.well-known/oauth-protected-resource/api/mcp"`.
- Supported JSON-RPC 2.0 methods: `initialize`, `notifications/initialized` (`202 Accepted`), `ping`, `tools/list`, and `tools/call`.

```bash
curl -X POST https://investors.yourfirm.com/api/mcp \
  -H "Authorization: Bearer cre_mcp_..." \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_offerings"}}'
```

---

## Verifying Webhook Signatures

Every webhook HTTP `POST` includes:

- `X-CREInvestor-Event`: event name (e.g., `distribution.executed`)
- `X-CREInvestor-Delivery`: unique UUID delivery ID
- `X-CREInvestor-Signature`: `t=<unix_seconds>,v1=<64_char_hex_hmac_sha256>`

Verify the signature over `${timestamp}.${rawBody}` using constant-time comparison and reject stale timestamps (e.g., older than 5 minutes):

```ts
import crypto from "node:crypto";

export function verifyCreInvestorWebhook(
  rawBody: string,
  sigHeader: string,
  signingSecret: string,
  maxAgeSeconds = 300
): boolean {
  const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(sigHeader.trim());
  if (!match) return false;
  const timestamp = Number(match[1]);
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > maxAgeSeconds) {
    return false;
  }
  const expected = crypto
    .createHmac("sha256", signingSecret)
    .update(`${timestamp}.${rawBody}`)
    .digest("hex");
  return crypto.timingSafeEqual(Buffer.from(match[2], "hex"), Buffer.from(expected, "hex"));
}
```
