---
id: operations
title: Operations, Key Rotation & Backups
sidebar_position: 7
---

# Operations: Key Rotation, Backups & Domain Migration

This runbook documents production lifecycle operations for CREInvestor operators. Full standalone markdown copies also live in the repository's `docs/` folder.

## 1. Zero-Downtime Master Key Rotation (`v{N}` → `v{N+1}`)

CREInvestor supports online rotation across all encrypted D1 fields (`tax_id_enc`, `totp_secret_enc`, `turnstile_secret_key_enc`, `bank_accounts.*_enc`, `webhooks.signing_secret_enc`), `documents.wrapped_dek`, and `documents.meta_mac` **without rewriting R2 ciphertext blobs**:

1. Generate the new 32-byte key and store it in your offline Recovery Kit:
   ```bash
   openssl rand -base64 32
   ```
2. Push both secrets atomically with `wrangler secret bulk` (keep current active `v{N}` in `ENCRYPTION_MASTER_KEY_PREVIOUS`):
   ```bash
   cat <<'EOF' | npx wrangler secret bulk
   {
     "ENCRYPTION_MASTER_KEY": "<NEW_vN+1_BASE64_KEY>",
     "ENCRYPTION_MASTER_KEY_PREVIOUS": "<CURRENT_ACTIVE_vN_BASE64_KEY>"
   }
   EOF
   ```
3. As a step-up-verified `sponsor_admin`:
   - `POST /api/admin/security/key-rotation/register` with `{ "newMasterKeyConfirmation": "<NEW_vN+1_KEY>" }`
   - `POST /api/admin/security/key-rotation/activate` (atomically sets `v{N}` → `draining`, `v{N+1}` → `active`, writes a dual-MAC `key.rotate` audit checkpoint, anchors to R2, and runs a bounded CAS re-encryption pass)
   - Repeat `POST /api/admin/security/key-rotation/reencrypt` until `remainingRows === 0` (`readyToFinalize: true`)
   - `POST /api/admin/security/key-rotation/finalize` (verifies zero rows still reference `v{N}`, anchors to R2, and marks `v{N}` as `retired`)
4. Remove `ENCRYPTION_MASTER_KEY_PREVIOUS`:
   ```bash
   npx wrangler secret delete ENCRYPTION_MASTER_KEY_PREVIOUS
   ```

:::warning Retain Retired Recovery Kits for Historical Backups
Never destroy retired master keys (`v1`, `v2`, ...) while any R2 `backups/` archive or D1 Time Travel retention window still holds records wrapped under that version.
:::

## 2. Point-in-Time Restore vs. Daily R2 Compliance Backups

- **Operational Disaster Recovery — Cloudflare D1 Time Travel**:
  Always use D1 Time Travel for consistent transactional restore across foreign-keyed tables (up to 30 days on Workers Paid):
  ```bash
  npx wrangler d1 time-travel info creinvestor-db
  npx wrangler d1 time-travel restore creinvestor-db --timestamp="2026-04-15T02:55:00Z"
  ```
- **Daily Off-Site Archival — 03:00 UTC Paged-SELECT JSONL to R2**:
  Runs automatically via cron (`0 3 * * *`) or on demand via `POST /api/admin/security/backups/run`. Exports every durable table in 500-row pages into ~1 MiB JSONL parts under `backups/YYYY-MM-DD/<runId>/` plus a SHA-256 `manifest.json`, logged to `AuditSequencer`. All encrypted columns remain ciphertext-only.
- **Recommended R2 Bucket Lock (WORM) Rules**:
  - `enc/`: **7 years** (or fund life + 7 years)
  - `audit-anchors/`: **7 years**
  - `backups/`: **1–7 years**

## 3. Canonical Domain Migration & Break-Glass Recovery

Before changing `canonicalDomain` (`PATCH /api/admin/security/settings` with step-up):

1. Attach the new Custom Domain to the Worker and add the hostname to your Cloudflare Turnstile widget.
2. Onboard `updates.<new-domain>` in Cloudflare Email Service (with **Email Preview OFF**).
3. Update `canonicalDomain` and notify Passkey-enrolled users to re-enroll (or serve `.well-known/webauthn` Related Origin Requests).

### CLI Break-Glass Commands

If a misconfigured Turnstile override or premature domain change locks admins out:

```bash
# Clear D1 Turnstile override (reverts to Worker TURNSTILE_* secrets):
npx wrangler d1 execute DB --remote --command \
  "UPDATE firm_settings SET turnstile_site_key = NULL, turnstile_secret_key_enc = NULL, turnstile_secret_key_version = NULL WHERE id = 'default';"

# Restore canonical_domain to an attached hostname:
npx wrangler d1 execute DB --remote --command \
  "UPDATE firm_settings SET canonical_domain = 'creinvestor.app' WHERE id = 'default';"
```
