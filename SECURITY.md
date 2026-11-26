# Security Policy

CREInvestor is designed to store highly sensitive commercial real estate investor records, including Schedule K-1s, partnership tax returns, TINs (SSN/EIN), and distribution bank details. Security is treated as a primary architectural requirement.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

- Report vulnerabilities privately via GitHub Security Advisories or email `security@creinvestor.app`.
- Include reproduction steps, affected commit/version, and potential impact.
- We aim to acknowledge reports within 48 hours and publish coordinated advisories with upgrade instructions for self-hosters.

## Architectural Security Guarantees

1. **Single-Tenant Isolation**: Each developer/sponsor deploys an independent instance onto their own Cloudflare account with dedicated D1, R2, Queues, Durable Objects, and encryption keys.
2. **Envelope Encryption at Rest**: Tax documents and attachments are encrypted client-to-Worker with chunked AES-256-GCM (per-object random 256-bit DEKs wrapped under versioned HKDF-derived KEKs) before storage in a strictly private R2 bucket.
3. **Field-Level PII Encryption**: TINs (SSN/EIN), TOTP secrets, and bank account details are encrypted at the application layer in D1 with random 96-bit nonces and row-bound AAD. No full-TIN blind index is stored.
4. **Hardened Auth & Audit Trail**: Argon2id password hashing, D1-primary sessions (`__Host-` cookies), mandatory TOTP MFA for sponsors, Passkey/Email-OTP step-up for tax documents, and a Durable-Object-serialized HMAC hash-chained audit log anchored to R2.

## Operator Responsibilities

Self-hosting operators must follow the hardening checklist in [README.md](./README.md) and [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md), including:
- Generating high-entropy 32-byte random keys with `openssl rand -base64 32` and keeping an offline recovery kit.
- Enabling GitHub branch protection and disabling non-production Workers Builds preview deployments.
- Disabling **Email Preview** in Cloudflare Email Service so investor updates are not retained in dashboard logs.
- Enabling R2 Bucket Lock retention policies on tax document, audit anchor, and backup prefixes.
- Updating instances promptly when security advisories are published (`git fetch upstream && git merge upstream/main`).
