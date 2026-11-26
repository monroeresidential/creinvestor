# Master Encryption Key Rotation & Recovery Runbook

CREInvestor encrypts sensitive D1 columns (TOTP secrets, Turnstile overrides, and—in upcoming commits—TINs, bank details, and R2 document DEKs) under versioned HKDF keys derived from `ENCRYPTION_MASTER_KEY`. Losing the master key makes encrypted records permanently unrecoverable.

## 1. Recovery Kit Requirements

1. Generate every master key with cryptographically secure randomness:
   ```bash
   openssl rand -base64 32
   ```
2. Record the key version (`v1`, `v2`, ...) and raw base64 string in **at least two offline / hardware-protected locations** (e.g., team password manager + physical safe).
3. Both initial setup and key rotation require re-entering the key and matching its HMAC fingerprint before the version can become active.

## 2. Zero-Downtime Key Rotation Procedure (`v{N}` -> `v{N+1}`)

Use `wrangler secret bulk` so both secrets update atomically in a single deployment:

1. Generate the new 32-byte key (`v{N+1}`) and save it to your offline Recovery Kit:
   ```bash
   openssl rand -base64 32
   ```
2. Push both secrets atomically (keep current active `v{N}` in `ENCRYPTION_MASTER_KEY_PREVIOUS`):
   ```bash
   cat <<'EOF' | npx wrangler secret bulk
   {
     "ENCRYPTION_MASTER_KEY": "<NEW_vN+1_BASE64_KEY>",
     "ENCRYPTION_MASTER_KEY_PREVIOUS": "<CURRENT_ACTIVE_vN_BASE64_KEY>"
   }
   EOF
   ```
   - While unregistered/pending, **all new encryptions and MACs continue using active `v{N}` (from `_PREVIOUS`)**.
3. Sign in as `sponsor_admin` with step-up MFA and register the candidate key:
   - `POST /api/admin/security/key-rotation/register` with `{ "newMasterKeyConfirmation": "<NEW_vN+1_KEY>" }`.
   - (If you need to abort a pending registration, call `POST /api/admin/security/key-rotation/cancel`.)
4. Activate the confirmed pending key:
   - `POST /api/admin/security/key-rotation/activate`:
     - Atomically batches `v{N}` -> `draining` and `v{N+1}` -> `active` in D1.
     - Appends a dual-MAC `key.rotate` checkpoint to `AuditSequencer` and anchors it to R2 (`audit-anchors/`).
     - Runs an idempotent compare-and-swap (CAS) re-encryption pass across encrypted D1 fields (`firm_settings.turnstile_secret_key_enc`, `users.totp_secret_enc`; R2 DEK re-wrap and `doc-meta-mac` rotation join this pass in Commit 5).
5. If `remainingOldVersions` is non-empty, repeat `POST /api/admin/security/key-rotation/reencrypt` until `readyToFinalize: true`.
6. Finalize and retire `v{N}`:
   - `POST /api/admin/security/key-rotation/finalize` verifies zero rows still reference `v{N}`, anchors the audit chain to R2, and marks `v{N}` as `retired`.
7. Remove `ENCRYPTION_MASTER_KEY_PREVIOUS`:
   ```bash
   npx wrangler secret delete ENCRYPTION_MASTER_KEY_PREVIOUS
   ```

## 3. Recovering from `503 Encryption Key Mismatch`

- **Mistyped or missing `ENCRYPTION_MASTER_KEY`**: Re-upload the exact key from your Recovery Kit via `npx wrangler secret put ENCRYPTION_MASTER_KEY`.
- **Removed `ENCRYPTION_MASTER_KEY_PREVIOUS` before finalizing**: Restore `v{N}` to `ENCRYPTION_MASTER_KEY_PREVIOUS`, run `/key-rotation/reencrypt` and `/key-rotation/finalize`, then delete `_PREVIOUS`.
