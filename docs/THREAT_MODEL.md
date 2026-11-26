# CREInvestor Threat Model

This document describes the primary threats to a single-tenant CREInvestor deployment holding tax returns (Schedule K-1s, Form 1065 attachments), investor PII (SSN/EIN), and distribution banking instructions, along with the mitigations built into the platform and required of operators.

## Assets to Protect

1. **Tax Documents in R2** (Schedule K-1s, partnership tax filings, FMV letters, subscription agreements).
2. **Investor PII in D1** (SSN/EIN, contact info, accreditation letters, bank routing/account numbers, TOTP secrets).
3. **Authentication & Authorization State** (sponsor admin sessions, investor sessions, invite/reset tokens, passkey credentials).
4. **Financial Integrity** (investor holdings, transaction ledger, bank payout instructions, waterfall calculations).
5. **Audit Trail** (who accessed which tax return, revealed a TIN, or modified bank instructions, and when).

## Threat Matrix & Mitigations

| Threat | Impact | Mitigation |
| --- | --- | --- |
| **1. R2 bucket leak or misconfiguration** | Exposure of K-1s and tax returns | Private R2 bucket (no public domain, no presigned URLs for tax docs). Every object is encrypted in the Worker using chunked AES-256-GCM with a unique random 256-bit DEK and immutable chunk AAD before `R2.put`. Ciphertext without D1 wrapped DEKs and Worker master key is unreadable. |
| **2. D1 database dump** | Exposure of SSN/EIN, bank details, or session hijacking | TINs, bank accounts, and TOTP secrets are AES-256-GCM encrypted at the field level (`f1.k{N}:...`) with random 96-bit nonces and UUID-row AAD. No full-TIN blind index is stored. Session tokens and reset/invite tokens are stored as SHA-256 hashes only. |
| **3. Master key typo, weak key, or silent loss during rotation** | Permanent loss of all tax documents or silent encryption under an unbacked-up key | Strict 32-byte random base64 validation rejecting weak/printable-ASCII passphrases. `key_versions` table tracks versioned key fingerprints; Recovery Kit requires owner to re-enter the key; pre-login `503` fail-closed guard halts writes on any fingerprint mismatch. |
| **4. Setup wizard hijack on `*.workers.dev`** | Attacker claims `sponsor_admin` on freshly deployed instance | Wizard is disabled unless a 32-byte `SETUP_TOKEN` secret is configured and verified in constant time. Domain-first handoff forces remaining setup onto the canonical custom domain; post-setup canonical-host allowlist rejects/redirects `*.workers.dev`, and README instructs committing `workers_dev: false`. |
| **5. GCM nonce reuse on document recategorization / rotation** | Loss of confidentiality and ciphertext forgery | Chunk AAD binds only immutable container fields (`v1`, `docId`, `chunkSize`, `chunkIndex`, `final`). Key rotation only re-wraps DEKs (`v1\|dek\|doc:{docId}\|kv:{N}`) and recomputes D1 metadata MACs. `encryptDocumentForStorage` generates a fresh random 256-bit DEK and 64-bit nonce prefix per object and zeroes the raw DEK immediately. |
| **6. IDOR across investor profiles & tax documents** | One LP downloads another LP's K-1 | Centralized RBAC policy module (`policy.ts`), principal-scoped data-access functions (`docsForPrincipal()`), and an automated CI route-manifest test failing if any API route lacks an explicit policy. Tax document downloads require recent step-up auth and write to the hash-chained audit log. |
| **7. Malicious PDF parsing RCE / memory DoS** | Compromise of Worker holding master encryption keys | The Worker **never** parses untrusted PDFs. Bulk K-1 matching extracts text hints client-side in the sponsor's browser using pinned `pdfjs-dist >= 4.2.67` (`isEvalSupported: false`, Web Worker, no `'unsafe-eval'` in CSP), with mandatory human confirmation. |
| **8. Distribution bank-account diversion fraud** | Attacker redirects investor distributions via compromised email or social engineering | Bank-detail changes require step-up auth, trigger immediate alerts to the prior email and sponsor admins, enforce dual control (`verified_by !== entered_by`) for staff-entered changes, and enforce a cooling-off period (holding payouts until verified). |
| **9. Account takeover via unverified `/signup` matching CRM email** | Attacker claims pre-imported investor's K-1s | `/signup` never auto-links to existing CRM contacts by email alone. Linking requires a sponsor-issued single-use hashed invite token or verified Email OTP + explicit sponsor approval. |
| **10. Sensitive financial data retained in email logs / queues** | Exposure to Cloudflare dashboard users or queue observers | Default notifications contain no financial figures and **never attach tax documents**. Queue payloads carry record IDs only. Setup wizard warns operators to disable **Email Preview** in Cloudflare Email Service. |
| **11. Compromised GitHub repo or CI/CD supply chain** | Malicious code deployed with access to `ENCRYPTION_MASTER_KEY`, D1, and R2 | `preview_urls: false` in `wrangler.jsonc`; documented hardening checklist requiring GitHub branch protection with reviews, disabling non-production Workers Builds branches, hardware-key 2FA on Cloudflare, committed lockfile + `npm ci`, and minimal dependencies. |
| **12. Audit log tampering or accidental deletion** | Concealment of unauthorized K-1 access or loss of tax records | All audit appends serialize through singleton Durable Object `AuditSequencer` (no forked chains) using HMAC hash-chaining anchored to an R2 prefix configured with Bucket Lock. Soft delete in app + scheduled paged-SELECT JSONL D1 backups to locked R2. |
