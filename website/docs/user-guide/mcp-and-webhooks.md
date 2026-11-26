---
id: mcp-and-webhooks
title: Read-Only OAuth MCP & Signed Webhooks
sidebar_position: 9
---

# Integrations: Read-Only OAuth 2.1 MCP & Signed Webhooks

Connect AI assistants and external CRM/accounting automation to your CREInvestor instance without ever exposing TINs, bank accounts, tax returns, or write access to sensitive financial records.

## Read-Only OAuth 2.1 MCP Server

CREInvestor exposes a strictly **read-only** Model Context Protocol (MCP) JSON-RPC 2.0 endpoint at `POST /api/mcp`, protected by OAuth 2.1 Bearer tokens with PKCE (`S256`) discovery metadata:

- **Protected Resource Metadata (RFC 9728)**: `GET /.well-known/oauth-protected-resource/api/mcp`
- **Authorization Server Metadata (RFC 8414)**: `GET /.well-known/oauth-authorization-server`

### Available Read-Only Scopes & Tools

| Scope | MCP Tool | What It Returns | Strictly Excluded |
| --- | --- | --- | --- |
| `read:offerings` | `list_offerings` | Offering names, asset types, Reg D rule, status, target raise, and aggregate committed/funded totals. | Individual LP names, emails, TINs, bank details, tax docs. |
| `read:updates` | `list_updates` | Published investor update titles, offering names, and publish timestamps. | Private drafts, recipient lists, contact PII. |
| `read:crm_summary` | `get_crm_summary` | Aggregate counts of contacts by status, accreditations by status, and tag counts. | Raw contact PII, notes, TINs, bank details. |
| `read:ledger_summary` | `get_ledger_summary` | Aggregate active holding counts, committed/funded totals, and posted distributions per offering. | Per-investor balances, TINs, bank accounts. |

### Connecting an AI Client

1. **OAuth 2.1 PKCE Flow (Recommended for MCP Clients)**:
   - Point your MCP client at `https://<your-domain>/api/mcp`.
   - When the client opens `GET /api/oauth/authorize`, sign in as `sponsor_admin` with step-up MFA, verify the displayed **Redirect destination origin** and requested scopes, and click **Approve Read-Only Access**.
2. **Direct Scoped Token (Admin Console)**:
   - In **Waterfalls & Ops → Read-Only OAuth MCP Tokens** (requires `sponsor_admin` + step-up MFA), select only the least-privilege scopes needed, click **Issue Token**, and copy the `cre_mcp_...` Bearer token (shown once).
   - Revoke any token immediately with the trash icon; revoked tokens return `401` on the very next request.

## Signed CRM & Ledger Webhooks

Subscribe external automation tools (Zapier, Make, n8n, or your internal backend) to real-time HTTPS events from **Waterfalls & Ops → Signed Webhooks**:

- **Supported Events**:
  - `contact.created`
  - `soft_commitment.submitted`
  - `capital_call.issued`
  - `distribution.executed`
  - `waterfall.finalized`
  - `webhook.test` (manual test ping)
- **Zero-PII Payloads**: Webhook bodies contain non-sensitive record IDs, statuses, and aggregate totals only — never TINs, bank routing/account numbers, or tax documents.
- **SSRF & Transport Hardening**: Targets must use `https://` on standard port 443 with a public FQDN (no raw IPs, `localhost`, `.local`/`.internal`, embedded credentials, or the instance's own canonical domain). Redirects (`3xx`) are never followed.
- **HMAC-SHA256 Signatures**: Every delivery includes `X-CREInvestor-Signature: t=<unix_seconds>,v1=<hex_hmac>` signed over `<unix_seconds>.<raw_json_body>` using your one-time `whsec_...` signing secret (encrypted at rest and automatically preserved across master key rotations). See the [Developer API Reference](/docs/developer/api-reference#verifying-webhook-signatures) for verification code examples.
