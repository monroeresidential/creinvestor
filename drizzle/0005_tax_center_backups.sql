-- Commit 6: K-1 Tax Center (expected delivery dates, investor tax document requests,
-- K-1 ready email notification linkage) and Off-Site D1 JSONL R2 Backup tracking.

ALTER TABLE email_deliveries ADD COLUMN document_id TEXT REFERENCES documents(id) ON DELETE SET NULL;
ALTER TABLE email_deliveries ADD COLUMN notification_type TEXT NOT NULL DEFAULT 'investor_update';

CREATE INDEX IF NOT EXISTS idx_email_deliveries_doc ON email_deliveries(document_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_deliveries_doc_contact
  ON email_deliveries(document_id, contact_id)
  WHERE document_id IS NOT NULL AND contact_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_documents_tax_lookup
  ON documents(tax_year, category, soft_deleted_at);

CREATE TABLE IF NOT EXISTS tax_expectations (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  tax_year INTEGER NOT NULL CHECK (tax_year >= 2000 AND tax_year <= 2100),
  expected_delivery_date TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_progress', 'ready', 'delayed')),
  notes TEXT,
  updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (offering_id, tax_year)
);

CREATE INDEX IF NOT EXISTS idx_tax_expectations_year ON tax_expectations(tax_year);

CREATE TABLE IF NOT EXISTS tax_document_requests (
  id TEXT PRIMARY KEY NOT NULL,
  requested_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE CASCADE,
  offering_id TEXT REFERENCES offerings(id) ON DELETE SET NULL,
  tax_year INTEGER NOT NULL CHECK (tax_year >= 2000 AND tax_year <= 2100),
  document_type TEXT NOT NULL DEFAULT 'tax_k1' CHECK (document_type IN ('tax_k1', 'tax_other', 'fmv_letter')),
  notes TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fulfilled', 'dismissed')),
  resolved_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  resolved_at TEXT,
  resolution_note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tax_requests_status ON tax_document_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_tax_requests_profile ON tax_document_requests(profile_id);

CREATE TABLE IF NOT EXISTS backup_runs (
  id TEXT PRIMARY KEY NOT NULL,
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('cron', 'manual')),
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  r2_prefix TEXT NOT NULL,
  manifest_key TEXT,
  table_count INTEGER NOT NULL DEFAULT 0,
  total_rows INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  started_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_backup_runs_started ON backup_runs(started_at);

INSERT OR REPLACE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0005_tax_center_backups', datetime('now'));
