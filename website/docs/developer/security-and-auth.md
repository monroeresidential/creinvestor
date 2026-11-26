---
id: security-and-auth
title: Security, Auth & RBAC Policy Manifest
sidebar_position: 3
---

# Security Architecture, Authentication & Policy Manifest

CREInvestor is architected to protect IRS Schedule K-1 tax returns, SSNs/EINs, and ACH/wire distribution instructions under strict defense-in-depth invariants.

## Authentication & Sessions

- **Password Hashing**: `argon2-wasm-edge` (Argon2id WASM bundled directly into the Worker).
- **D1 Primary Sessions**: Opaque 256-bit random tokens stored SHA-256 hashed in D1 (`sessions`), issued as `HttpOnly; Secure; SameSite=Lax` cookies with `__Host-` prefix on HTTPS. Session cookies rotate automatically on login, MFA completion, and step-up elevation.
- **Mandatory Sponsor MFA**: `sponsor_admin` and `sponsor_member` accounts must satisfy primary MFA (`TOTP` or `WebAuthn Passkey`) before accessing workspace endpoints.
- **WebAuthn Passkeys**: CBOR/COSE ES256 & RS256 verification (with ED `0x80` extension support), canonical-domain RP ID binding (blocked on `*.workers.dev`), atomic `sign_count` clone detection, and per-user passkey limits.
- **Strongest-Factor Step-Up (`STEP_UP_VALID_MS = 10 min`)**:
  - If a user has enrolled a Passkey or TOTP app, `allowedStepUpMethods()` restricts step-up strictly to enrolled strong factors (Email OTP is rejected as a downgrade).
  - Direct Email OTP step-up is available only to investors with neither Passkey nor TOTP enrolled.

## Centralized `ROUTE_POLICIES` Manifest

Every API route in the codebase is declared in `ROUTE_POLICIES` (`src/server/security/policy.ts`) with an explicit policy tier:

| Policy Tier | Enforcement |
| --- | --- |
| `public` | Unauthenticated (or self-authenticating, e.g., `POST /api/mcp` Bearer-only, `POST /api/oauth/token`, `POST /api/public/deal-rooms/:slug/*`). |
| `setup_token` | Constant-time verified 32-byte `SETUP_TOKEN` (disabled once deleted or setup completes). |
| `authenticated_allow_pending_mfa` | Valid session cookie; allowed before primary MFA completion (e.g., `/api/auth/mfa/verify`, `/api/auth/me`). |
| `authenticated` | Valid session cookie + primary MFA satisfied (all roles). |
| `step_up_any` | `authenticated` + valid strongest-factor step-up within 10 minutes (e.g., bank account edits, email change, passkey management). |
| `sponsor_any` | `sponsor_admin` or `sponsor_member` with primary MFA satisfied. |
| `step_up_sponsor_any` | `sponsor_any` + recent step-up (e.g., updating profile mailing address / payout preference). |
| `sponsor_admin` | `sponsor_admin` with primary MFA satisfied. |
| `step_up_sponsor_admin` | `sponsor_admin` + recent step-up (e.g., TIN set/reveal, bank dual-control verify, waterfall finalize, distribution batch execute/release, MCP token/OAuth authorize, webhook CRUD, key rotation, backups). |

`test/auth-policy.test.ts` runs a live **401/403 RBAC matrix** against every single route in `ROUTE_POLICIES` inside `workerd` so no route can ever ship unprotected or mis-scoped.

## Tamper-Evident Audit Logging (`AuditSequencer`)

- All security-critical writes (`auth.*`, `crm.tin_revealed`, `doc.download`, `bank.*`, `waterfall.*`, `distribution.*`, `mcp.*`, `webhook.*`, `backup.completed`, `key.rotate`) serialize through the singleton SQLite Durable Object **`AuditSequencer`**.
- Each entry computes `entry_hash = HMAC(prev_hash || v1 || seq || ts || actor || role || action || target_type || target_id || meta)` and replicates to D1 (`audit_logs`).
- Hourly crons and key-rotation checkpoints anchor the chain head to private R2 (`audit-anchors/`), intended for WORM R2 Bucket Lock.

## Threat Model Summary

| Threat | Primary Mitigation |
| --- | --- |
| R2 bucket leak or misconfiguration | Private R2 only + `CREE` v1 per-object AES-256-GCM encryption + zero presigned tax URLs. |
| D1 dump | Per-row `f1.k{N}:` AES-256-GCM encryption for TINs/bank/TOTP/webhooks, zero TIN blind index, SHA-256 hashed sessions/tokens. |
| Malicious PDF RCE / Worker OOM | Worker **never** parses PDFs; K-1 hint extraction runs client-side in a browser `pdfjs-dist` Web Worker (`isEvalSupported: false`). |
| Payout bank / check diversion fraud | Step-up + immediate alerts to investor & all admins + cooling-off hold + permanent dual control (`bank_accounts.sponsor_delegate_user_id` + append-only `user_admin_recoveries`) + atomic live SQL `EXISTS` predicates inside distribution execution/release. |
| Inbound email spoofing | Inspects only the topmost Cloudflare `*.cloudflare.net` `Authentication-Results` header, strictly binding DMARC `header.from` to the single `From:` domain (or SPF+DKIM to envelope domain). |
| Webhook SSRF & redirect bypass | HTTPS port-443 public FQDN only, blocks IPs/localhost/internal/own canonical domain, `redirect: "manual"` rejecting all 3xx responses, 10s timeout, `executionCtx.waitUntil` async dispatch. |
