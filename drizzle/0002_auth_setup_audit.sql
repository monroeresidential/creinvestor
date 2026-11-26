-- Commit 3: Auth, Firm Settings, Key Versions, Sessions, Recovery Codes, Tokens & Replicated Audit Logs

CREATE TABLE IF NOT EXISTS firm_settings (
  id TEXT PRIMARY KEY NOT NULL CHECK (id = 'default'),
  canonical_domain TEXT,
  firm_name TEXT,
  sender_email TEXT,
  sender_name TEXT,
  security_contact_email TEXT,
  security_txt_expires_at TEXT,
  turnstile_site_key TEXT,
  turnstile_secret_key_enc TEXT,
  turnstile_secret_key_version INTEGER,
  email_preview_off_confirmed INTEGER NOT NULL DEFAULT 0,
  branding_primary_color TEXT NOT NULL DEFAULT '#10b981',
  setup_step INTEGER NOT NULL DEFAULT 0,
  setup_recovery_confirmed_at TEXT,
  setup_recovery_fingerprint TEXT,
  setup_totp_email TEXT,
  setup_totp_secret_enc TEXT,
  setup_totp_secret_key_version INTEGER,
  setup_completed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS key_versions (
  version INTEGER PRIMARY KEY NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'draining', 'retired')),
  recovery_confirmed_at TEXT,
  created_at TEXT NOT NULL,
  activated_at TEXT,
  retired_at TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY NOT NULL,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('sponsor_admin', 'sponsor_member', 'co_sponsor', 'investor')),
  password_hash TEXT NOT NULL,
  totp_secret_enc TEXT,
  totp_secret_key_version INTEGER,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_enrolled_at TEXT,
  totp_last_used_step INTEGER,
  totp_failed_attempts INTEGER NOT NULL DEFAULT 0,
  totp_locked_at TEXT,
  email_otp_failed_attempts INTEGER NOT NULL DEFAULT 0,
  email_otp_locked_until TEXT,
  passkey_count INTEGER NOT NULL DEFAULT 0,
  email_verified_at TEXT,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_totp_key_version ON users(totp_secret_key_version);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_codes_user_id ON recovery_codes(user_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  mfa_verified_at TEXT,
  mfa_attempts INTEGER NOT NULL DEFAULT 0,
  step_up_verified_at TEXT,
  step_up_method TEXT CHECK (step_up_method IS NULL OR step_up_method IN ('totp', 'email_otp', 'passkey')),
  ip_hash TEXT,
  user_agent TEXT,
  last_seen_at TEXT NOT NULL,
  idle_expires_at TEXT NOT NULL,
  absolute_expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(absolute_expires_at);

CREATE TABLE IF NOT EXISTS auth_tokens (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('password_reset', 'email_otp_step_up', 'email_verify', 'invite')),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_purpose ON auth_tokens(user_id, purpose);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires ON auth_tokens(expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
  seq INTEGER PRIMARY KEY NOT NULL,
  key_version INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  actor_id TEXT,
  actor_role TEXT,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT,
  metadata_json TEXT NOT NULL,
  rotation_prev_mac TEXT,
  rotation_prev_key_version INTEGER
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_id);

UPDATE system_meta
SET value = '0002_auth_setup_audit', updated_at = '2026-11-26T00:00:00.000Z'
WHERE key = 'schema_version';
