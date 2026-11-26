---
id: local-development
title: Local Development & Testing
sidebar_position: 8
---

# Local Development, Testing & Contributing

## Local Environment Setup

1. Clone the repository and install dependencies:
   ```bash
   git clone https://github.com/monroeresidential/creinvestor.git
   cd creinvestor
   npm ci
   ```
2. Create `.dev.vars` (gitignored) from `.dev.vars.example`:
   ```bash
   cp .dev.vars.example .dev.vars
   ```
   Fill in freshly generated 32-byte random keys (`openssl rand -base64 32`) plus Cloudflare Turnstile always-pass local test keys (`DEV_ALLOW_LOCALHOST=true` is honored **only** when the request hostname is `localhost` or `127.0.0.1`):
   ```ini
   ENCRYPTION_MASTER_KEY=<output of: openssl rand -base64 32>
   SETUP_TOKEN=<output of: openssl rand -base64 32>
   TURNSTILE_SITE_KEY=1x00000000000000000000AA
   TURNSTILE_SECRET_KEY=1x0000000000000000000000000000000AA
   DEV_ALLOW_LOCALHOST=true
   ```
3. Apply local D1 migrations and start the Vite + Cloudflare Workers dev server:
   ```bash
   npm run db:migrations:local
   npm run dev
   ```

## Verification Suite (`workerd`)

All 9 integration and unit test suites run inside the real **Cloudflare `workerd` runtime** via `@cloudflare/vitest-plugin`:

```bash
npm run typecheck             # TypeScript strict mode check (tsc --noEmit)
npm test                      # Vite production build + all 9 workerd Vitest suites (45 tests)
npx wrangler deploy --dry-run # Verify Worker bundle, WASM modules, and all 9 Cloudflare bindings
```

### Test Suites (`test/`)

- `test/scaffold.test.ts` — Health, status, CSP headers, schema version, bindings.
- `test/crypto.test.ts` — OpenSSL reference test vectors for HKDF, `f1.k{N}:`, `w1.k{N}:`, `m1.k{N}:`, `CREE` v1 streaming, and audit hash chain.
- `test/auth-policy.test.ts` — Setup Wizard, canonical host/503/CSRF, live **401/403 RBAC matrix across all `ROUTE_POLICIES`**, TOTP lockout, strongest-factor step-up, `AuditSequencer`, Turnstile, and atomic v1→v2 key rotation.
- `test/crm.test.ts` — Contacts, encrypted TINs, profiles, scopes, pipelines, ledger integrity, CSV import/export.
- `test/updates-email-docs.test.ts` — Updates fan-out, `EMAIL_QUEUE`/`EMAIL_DLQ`, RFC 8058 unsubscribe, encrypted docs, minimal portal.
- `test/tax-backups.test.ts` — K-1 matching, confirmation, step-up tax downloads, `cpa_tax_only` scoping, FMV letters, 03:00 R2 JSONL backups.
- `test/portal-passkeys-bank-inbound.test.ts` — WebAuthn passkeys, bank dual-control/cooling-off/recovery ledger, payout address holds, dual-confirmed email changes, inbound reply subdomain.
- `test/deal-rooms.test.ts` — 506(b)/506(c) isolation, opt-in doc allowlist, encrypted galleries, soft commitments/waitlists, Offering Insights.
- `test/waterfalls-calls-mcp-webhooks.test.ts` — Multi-tier integer-cent waterfalls, multi-period ROC/GP-promote continuity, piecewise mid-fund pref accrual, capital calls, fraud-controlled distribution batches, OAuth 2.1 PKCE MCP, and signed webhooks across key rotation.

## Code & Security Conventions for Contributors

- **Strict CSP Hygiene**: Never introduce inline `style={...}` attributes, inline `<script>` tags, or `dangerouslySetInnerHTML` in React components (`src/client/`).
- **Mandatory Policy Manifest**: Every new `/api/*` endpoint must be registered in `ROUTE_POLICIES` (`src/server/security/policy.ts`) and wrapped with `enforceManifestPolicy(...)`.
- **Single-Transaction Atomic Mutations**: Prefer single `db.batch([...])` CAS statements over multi-round-trip read-modify-write sequences.

## Building & Running the Docusaurus Docs Site

```bash
cd website
npm ci
npm start        # Live docs preview at http://localhost:3000/creinvestor/
npm run build    # Static build (fails on broken links)
```
