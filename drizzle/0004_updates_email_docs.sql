-- Commit 5: Investor Updates, Cloudflare Email Service Deliveries & Unsubscribes,
-- General Encrypted Documents, and Minimal LP Portal Invites.

ALTER TABLE firm_settings ADD COLUMN email_sender_degraded_at TEXT;
ALTER TABLE firm_settings ADD COLUMN email_sender_degraded_reason TEXT;

CREATE TABLE IF NOT EXISTS documents (
  id TEXT PRIMARY KEY NOT NULL,
  r2_key TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  plaintext_size_bytes INTEGER NOT NULL CHECK (plaintext_size_bytes >= 0 AND plaintext_size_bytes <= 52428800),
  ciphertext_size_bytes INTEGER NOT NULL CHECK (ciphertext_size_bytes > 0),
  ciphertext_sha256 TEXT NOT NULL,
  wrapped_dek TEXT NOT NULL,
  dek_key_version INTEGER NOT NULL,
  meta_mac TEXT NOT NULL,
  meta_mac_key_version INTEGER NOT NULL,
  profile_id TEXT REFERENCES investor_profiles(id) ON DELETE RESTRICT,
  offering_id TEXT REFERENCES offerings(id) ON DELETE SET NULL,
  tax_year INTEGER,
  uploaded_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  soft_deleted_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_documents_dek_kv ON documents(dek_key_version);
CREATE INDEX IF NOT EXISTS idx_documents_mac_kv ON documents(meta_mac_key_version);
CREATE INDEX IF NOT EXISTS idx_documents_profile ON documents(profile_id);
CREATE INDEX IF NOT EXISTS idx_documents_offering ON documents(offering_id);
CREATE INDEX IF NOT EXISTS idx_documents_category ON documents(category);
CREATE INDEX IF NOT EXISTS idx_documents_soft_deleted ON documents(soft_deleted_at);

CREATE TABLE IF NOT EXISTS investor_updates (
  id TEXT PRIMARY KEY NOT NULL,
  title TEXT NOT NULL,
  subject TEXT NOT NULL,
  body_html TEXT NOT NULL,
  body_text TEXT NOT NULL,
  audience_type TEXT NOT NULL,
  offering_id TEXT REFERENCES offerings(id) ON DELETE SET NULL,
  tag_id TEXT REFERENCES tags(id) ON DELETE SET NULL,
  include_performance_summary INTEGER NOT NULL DEFAULT 0,
  email_delivery_mode TEXT NOT NULL DEFAULT 'notification_only',
  status TEXT NOT NULL DEFAULT 'draft',
  published_at TEXT,
  published_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investor_updates_status ON investor_updates(status, published_at);
CREATE INDEX IF NOT EXISTS idx_investor_updates_offering ON investor_updates(offering_id);

CREATE TABLE IF NOT EXISTS update_attachments (
  update_id TEXT NOT NULL REFERENCES investor_updates(id) ON DELETE CASCADE,
  document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (update_id, document_id)
);

CREATE INDEX IF NOT EXISTS idx_update_attachments_doc ON update_attachments(document_id);

CREATE TABLE IF NOT EXISTS email_deliveries (
  id TEXT PRIMARY KEY NOT NULL,
  update_id TEXT REFERENCES investor_updates(id) ON DELETE CASCADE,
  contact_id TEXT REFERENCES contacts(id) ON DELETE SET NULL,
  recipient_email TEXT NOT NULL,
  list_type TEXT NOT NULL DEFAULT 'investor_updates',
  status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error_code TEXT,
  last_error_message TEXT,
  provider_message_id TEXT,
  next_retry_at TEXT,
  queued_at TEXT NOT NULL,
  sent_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE (update_id, contact_id)
);

CREATE INDEX IF NOT EXISTS idx_email_deliveries_status_retry ON email_deliveries(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_email_deliveries_status_queued ON email_deliveries(status, queued_at);
CREATE INDEX IF NOT EXISTS idx_email_deliveries_update ON email_deliveries(update_id);

CREATE TABLE IF NOT EXISTS email_unsubscribes (
  id TEXT PRIMARY KEY NOT NULL,
  email TEXT NOT NULL,
  list_type TEXT NOT NULL,
  source TEXT NOT NULL,
  unsubscribed_at TEXT NOT NULL,
  UNIQUE (email, list_type)
);

CREATE INDEX IF NOT EXISTS idx_email_unsubscribes_email ON email_unsubscribes(email);

CREATE TABLE IF NOT EXISTS email_unsubscribe_tokens (
  id TEXT PRIMARY KEY NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  list_type TEXT NOT NULL,
  purpose TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_unsubscribe_tokens_expires ON email_unsubscribe_tokens(expires_at);

CREATE TABLE IF NOT EXISTS investor_invites (
  id TEXT PRIMARY KEY NOT NULL,
  contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  invited_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  expires_at TEXT NOT NULL,
  accepted_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investor_invites_contact ON investor_invites(contact_id);
CREATE INDEX IF NOT EXISTS idx_investor_invites_expires ON investor_invites(expires_at);

INSERT OR REPLACE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0004_updates_email_docs', datetime('now'));
