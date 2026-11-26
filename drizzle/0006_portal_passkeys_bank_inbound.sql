-- Commit 7: Full Investor Portal, WebAuthn Passkeys, Encrypted Bank Accounts with
-- Dual Control & Cooling-Off Period, Dual-Confirmed Email Changes, and Inbound Reply Subdomain.

ALTER TABLE firm_settings ADD COLUMN bank_cooling_off_hours INTEGER NOT NULL DEFAULT 72;
ALTER TABLE firm_settings ADD COLUMN inbound_reply_domain TEXT;

ALTER TABLE investor_profiles ADD COLUMN payout_address_cooling_off_until TEXT;

-- Append-only ledger of every sponsor_admin who has performed account recovery (email change or passkey reset)
-- on an investor/co_signer user. Persisted permanently (never overwritten, never expires) so NO recovering admin
-- can ever bypass dual control by verifying bank details entered by that user.
CREATE TABLE IF NOT EXISTS user_admin_recoveries (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recovered_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  action TEXT NOT NULL CHECK (action IN ('email_change', 'passkey_reset')),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_admin_recoveries_user ON user_admin_recoveries(user_id);
CREATE INDEX IF NOT EXISTS idx_user_admin_recoveries_lookup
  ON user_admin_recoveries(user_id, recovered_by_user_id);

ALTER TABLE activities ADD COLUMN inbound_message_id_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_activities_inbound_msg_hash
  ON activities(inbound_message_id_hash)
  WHERE inbound_message_id_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS bank_accounts (
  id TEXT PRIMARY KEY NOT NULL,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE CASCADE,
  bank_name TEXT NOT NULL,
  account_holder_name TEXT NOT NULL,
  account_type TEXT NOT NULL CHECK (account_type IN ('checking', 'savings')),
  routing_number_enc TEXT NOT NULL,
  account_number_enc TEXT NOT NULL,
  bank_key_version INTEGER NOT NULL,
  routing_last4 TEXT NOT NULL,
  account_last4 TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  entered_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  entered_by_role TEXT NOT NULL,
  sponsor_delegate_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  verified_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  verified_at TEXT,
  cooling_off_until TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bank_accounts_profile ON bank_accounts(profile_id, status);
CREATE INDEX IF NOT EXISTS idx_bank_accounts_kv ON bank_accounts(bank_key_version);

CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key_spki_b64 TEXT NOT NULL,
  algorithm INTEGER NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  nickname TEXT NOT NULL,
  transports_json TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'step_up')),
  challenge TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS email_change_requests (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  old_email TEXT NOT NULL,
  new_email TEXT NOT NULL,
  old_token_hash TEXT NOT NULL UNIQUE,
  new_token_hash TEXT NOT NULL UNIQUE,
  old_confirmed_at TEXT,
  new_confirmed_at TEXT,
  completed_at TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_change_user ON email_change_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_email_change_expires ON email_change_requests(expires_at);

INSERT OR REPLACE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0006_portal_passkeys_bank_inbound', datetime('now'));
