---
id: architecture
title: Architecture & Cloudflare Bindings
sidebar_position: 1
---

# System Architecture & Cloudflare Bindings

CREInvestor is a **single-tenant-per-instance** TypeScript web application running inside a single Cloudflare Worker (`src/server/index.ts`) paired with a static React 19 + Tailwind CSS v4 SPA (`src/client/`) built with `@cloudflare/vite-plugin`.

## Why Single-Tenant Per Instance?

Each CRE sponsor deploys their own isolated Worker, D1 database, private R2 bucket, Queues, Durable Objects, and `ENCRYPTION_MASTER_KEY` on their own Cloudflare account. Even a critical vulnerability in one sponsor's instance or misconfiguration of one sponsor's IAM cannot access another sponsor's K-1s, SSNs/EINs, or banking records.

## Cloudflare Resource Topology (`wrangler.jsonc`)

| Binding | Cloudflare Service | Purpose |
| --- | --- | --- |
| `ASSETS` | Workers Static Assets | Serves the compiled React SPA (`dist/client`) with strict CSP headers (`public/_headers` + Worker middleware). |
| `DB` | Cloudflare D1 (SQLite) | Primary relational store for auth/sessions, CRM, ledger, document metadata + wrapped DEKs, deal rooms, waterfalls, capital calls, distributions, MCP tokens, and webhooks. All requests use `primaryDb(env.DB)` (`withSession("first-primary")`). |
| `DOCS_BUCKET` | Cloudflare R2 (Private) | Strictly private object storage for `CREE` v1 encrypted documents (`enc/`), HMAC audit chain anchors (`audit-anchors/`), and daily off-site JSONL compliance backups (`backups/`). Never public; no presigned tax-doc URLs. |
| `SECURITY_LIMITER` | Durable Object (SQLite) | Progressive rate limiting, TOTP lockout enforcement, per-token MCP rate limits, and public deal-room abuse throttling. |
| `AUDIT_SEQUENCER` | Durable Object (SQLite) | Singleton serialized HMAC hash-chained audit sequencer eliminating forked chains under concurrency, with D1 replication and R2 anchoring. |
| `EMAIL` | Cloudflare Email Service | Direct transactional `send_email` binding (MFA OTPs, password resets, invites, security alerts) + inbound `email()` handler for optional reply subdomain. |
| `EMAIL_QUEUE` / `EMAIL_DLQ` | Cloudflare Queues | Asynchronous fan-out for bulk investor updates and K-1 Ready notices, classifying permanent vs. transient failures with DLQ capture and hourly retry. |
| `APP_CACHE` | Cloudflare KV | Public firm branding config cache only — **never** used for sessions, tokens, or PII. |
| Cron Triggers | Workers Scheduled (`0 * * * *`, `0 3 * * *`) | Hourly: prune expired sessions/tokens/invites/challenges/OAuth codes, email maintenance, audit anchoring. Daily `03:00 UTC`: paged-SELECT JSONL off-site D1 compliance backup to locked R2. |

## Worker Request Lifecycle (`src/server/index.ts`)

Every incoming HTTP request traverses a fail-closed middleware pipeline before hitting route handlers:

1. **Security Headers Middleware** (`src/server/middleware/security-headers.ts`): Applies strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on API routes (respecting route-specific headers like the OAuth consent page's scoped `form-action`).
2. **D1 Availability & Canonical-Domain Gate**: Reads `firm_settings` via `primaryDb(env.DB)` (failing closed with `503` if D1 is unreachable). After setup completes, non-canonical hosts (including `*.workers.dev`) receive `421` on `/api/*` or `308` redirect to `https://<canonical_domain>` on page routes.
3. **Pre-Login Key-Mismatch Fail-Closed Gate (`503`)**: Calls `resolveKeyRingState(env)`. If `ENCRYPTION_MASTER_KEY` does not match the registered `key_versions` HMAC fingerprint, the Worker halts with `503` (JSON on `/api/*`, recovery HTML on pages) rather than silently encrypting under an unbacked-up key.
4. **CSRF & Origin Enforcement** (`src/server/security/host-csrf.ts`): All mutating `/api/*` requests require same-origin `Origin`/`Referer`, `Sec-Fetch-Site` check, and `application/json` or `multipart/form-data` (exempting only RFC 8058 one-click unsubscribe POSTs and cookieless Bearer-only `POST /api/mcp` / `POST /api/oauth/token`).
5. **Centralized Manifest RBAC (`enforceManifestPolicy`)**: Every single API route invokes `enforceManifestPolicy("<METHOD> <PATH>")` verified against `ROUTE_POLICIES` in `src/server/security/policy.ts`.

## Repository Layout

```text
├── drizzle/                    # 8 ordered SQLite D1 migrations (0001..0008)
├── src/
│   ├── shared/                 # Shared CSP headers & browser/server K-1 filename sanitizer
│   ├── server/
│   │   ├── crypto/             # Pure WebCrypto primitives (HKDF, AES-GCM, CREE v1, MAC, audit chain)
│   │   ├── db/                 # Drizzle schema & D1 primary session helper
│   │   ├── durable-objects/    # SecurityLimiter & AuditSequencer SQLite DOs
│   │   ├── middleware/         # Global security headers middleware
│   │   ├── routes/             # Hono routers (auth, setup, crm, ledger, updates, docs, tax, portal, bank, passkeys, deal-rooms, waterfalls, capital-calls, mcp, webhooks)
│   │   ├── security/           # Policy manifest, sessions, TOTP, Turnstile, bank controls, backups, webhooks, inbound email
│   │   └── waterfall/          # Pure integer-cent multi-tier waterfall engine
│   └── client/                 # React 19 SPA (zero inline styles, zero dangerouslySetInnerHTML)
├── test/                       # 9 Vitest workerd test suites (45 tests)
├── docs/                       # Operational runbooks & threat model markdown
└── website/                    # Docusaurus v3 User & Developer documentation site
```
