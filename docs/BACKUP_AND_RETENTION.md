# Backup, Point-in-Time Restore, and Retention Guide

CREInvestor separates **transactional point-in-time database recovery** from **off-site immutable compliance archival** so commercial real estate sponsors can satisfy both operational RTO/RPO goals and multi-year IRS / SEC tax-record retention requirements.

---

## 1. Consistent Point-in-Time Restore: Cloudflare D1 Time Travel

For operational disaster recovery (accidental deletions, bad migrations, or rollback to a consistent transactional state), **always use Cloudflare D1 Time Travel** rather than replaying JSONL exports.

D1 Time Travel preserves SQLite transactional consistency across all foreign-keyed tables (`contacts`, `investor_profiles`, `holdings`, `transactions`, `documents`, `key_versions`, `audit_logs`) with up to **30 days** of continuous history on the Workers Paid plan.

```bash
# Inspect the current D1 bookmark before any risky maintenance
npx wrangler d1 time-travel info creinvestor-db

# Restore to a specific RFC 3339 timestamp or bookmark
npx wrangler d1 time-travel restore creinvestor-db --timestamp="2026-04-15T02:55:00Z"
```

> **Important:** Immediately after a D1 Time Travel restore, verify `GET /api/admin/security/audit-logs` and confirm the active `ENCRYPTION_MASTER_KEY` matches the `key_versions` table at that point in time (see Section 4 below).

---

## 2. Daily Off-Site Compliance Copy (Paged-SELECT JSONL to R2)

Every day at **03:00 UTC** (`0 3 * * *`), the Worker runs `runOffsiteD1Backup(env, "cron")` (also triggerable on demand by a step-up-verified `sponsor_admin` via `POST /api/admin/security/backups/run`).

### Export Format & Location
- **R2 Prefix:** `backups/YYYY-MM-DD/<runId>/`
- **Table Parts:** `backups/YYYY-MM-DD/<runId>/<table>.part-0001.jsonl` (paged by `rowid ASC` in 500-row pages and split into ~1 MiB parts so Worker memory stays flat).
- **Manifest:** `backups/YYYY-MM-DD/<runId>/manifest.json` listing schema version, timestamps, row counts, byte sizes, and the SHA-256 digest of every JSONL part.
- **Tamper Evidence:** On completion, the Worker records `manifestKey`, `manifestSha256Hex`, `tableCount`, `totalRows`, and `totalBytes` in the HMAC hash-chained `audit_logs` (`action = 'backup.completed'`), which is independently anchored to locked R2 (`audit-anchors/*`).

### Snapshot Consistency Disclaimer
Because Cloudflare Workers query D1 over stateless paged `SELECT` statements, the daily JSONL export is an **off-site compliance archival copy**, **not** a single-instant ACID snapshot. Concurrent writes during the 03:00 UTC window may span adjacent tables. Use **D1 Time Travel** for transactional point-in-time restore; use the R2 JSONL exports for long-term off-site archival, legal discovery, or independent auditing.

### Excluded Ephemeral Tables
To minimize credential exposure, short-lived session and challenge tables are intentionally excluded from off-site JSONL exports:
- `sessions`
- `auth_tokens`
- `email_unsubscribe_tokens`
- `backup_runs`

All sensitive fields that *are* exported (`investor_profiles.tax_id_enc`, `users.totp_secret_enc`, `firm_settings.turnstile_secret_key_enc`, `documents.wrapped_dek`, `documents.meta_mac`) remain **ciphertext-only** inside the JSONL files — plaintext TINs, TOTP secrets, and document DEKs are never written to backups.

### Retained Credential Hashes & Bucket Security
To allow full account recovery after a catastrophic D1 loss, off-site backups retain one-way hashed authentication records (`users.password_hash` Argon2id hashes, `recovery_codes` SHA-256 hashes, and active `investor_invites.token_hash` values; expired invites are pruned hourly). Treat the `backups/` R2 prefix with the same strict least-privilege Cloudflare IAM controls as production D1, and rotate credentials if R2 read access is ever compromised.

---

## 3. R2 Bucket Lock & Immutability Retention Rules

Configure **R2 Bucket Lock** (WORM retention) on your private `creinvestor-docs` bucket using prefix-scoped rules in the Cloudflare Dashboard or API:

| R2 Prefix | Contents | Recommended Lock Retention | Rationale |
| --- | --- | --- | --- |
| `enc/` | `CREE` v1 encrypted K-1s, tax docs, and general investor docs | **7 years** (or fund life + 7 years) | IRS partnership return & Schedule K-1 retention; protects against ransomware or compromised admin deletion. Soft-delete in D1 hides docs from users immediately without destroying locked ciphertext. |
| `audit-anchors/` | HMAC-signed audit-log chain head anchors | **7 years** | Prevents post-hoc truncation or rewriting of historical audit trails even if D1 is compromised. |
| `backups/` | Daily off-site JSONL D1 compliance exports & manifests | **1–7 years** (per firm policy) | Off-site archival copy immune to accidental deletion or overwrite. |

> **Never enable public R2 access or custom public domains** on `creinvestor-docs`. All downloads must stream through the Worker (`GET /api/documents/:id/download`), which enforces RBAC, step-up authentication for tax documents, metadata MAC verification, and audit logging.
>
> **Note on Upload Cleanup under Bucket Lock:** If an upload writes ciphertext to `enc/{docId}.cree` and subsequently fails before committing the D1 row, the Worker attempts best-effort `DOCS_BUCKET.delete(r2Key)`. Once R2 Bucket Lock is enabled on `enc/`, that delete is intentionally rejected by R2 and ignored; the orphaned ciphertext blob has no D1 record, no wrapped DEK, and is cryptographically inaccessible until its retention lock expires.

---

## 4. Master Key Rotation & Wrapped-DEK Retention Implications

Because `documents.wrapped_dek` and field-level ciphertexts (`f1.k{N}:...`) inside historical backups are encrypted under the master key version active **at the time each backup was taken**:

1. **Live Production Rotation (`v{N}` -> `v{N+1}`):**
   - Rotating the master key re-wraps every live `documents.wrapped_dek`, recomputes `documents.meta_mac`, and re-encrypts live PII columns in D1 under `v{N+1}` without re-encrypting R2 `enc/*.cree` blobs.
   - Once finalized, `v{N}` is retired from Cloudflare Worker secrets (`ENCRYPTION_MASTER_KEY_PREVIOUS` removed).
2. **Historical Backup & D1 Time Travel Caveat:**
   - Any R2 JSONL backup written *before* key rotation finalized still contains `wrapped_dek` and `f1.k{N}:` values wrapped under **`v{N}`** (not `v{N+1}`).
   - Similarly, restoring D1 via Time Travel to a timestamp prior to rotation reverts `documents.wrapped_dek` and `key_versions` back to **`v{N}`**.
   - **Operational Rule:** **NEVER destroy the offline Recovery Kit for a retired master key (`v1`, `v2`, ...)** while any R2 `backups/` archive or compliance retention window still references records created under that key version! Store retired Recovery Kits in offline cold storage (e.g., encrypted hardware vault / sealed safe deposit box) for the full retention duration of the corresponding R2 backups.
3. **Soft-Deleted Documents:**
   - Soft-deleting a document sets `documents.soft_deleted_at` in D1 and blocks downloads immediately while leaving the locked `enc/{docId}.cree` object untouched in R2.
   - Because key rotation re-wraps `wrapped_dek` across all rows in `documents` (including soft-deleted rows), live compliance records remain decryptable by authorized recovery procedures under the active key version as well.
