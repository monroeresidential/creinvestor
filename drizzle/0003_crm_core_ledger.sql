-- Commit 4: Investor CRM, Multi-Entity Profiles (Encrypted TIN, NO blind index),
-- Profile Shares, Accreditations, Tags, Pipelines, Tasks, Activities, and Core Holdings/Transactions Ledger.

CREATE TABLE IF NOT EXISTS contacts (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT UNIQUE REFERENCES users(id) ON DELETE SET NULL,
  first_name TEXT NOT NULL,
  last_name TEXT NOT NULL,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  company TEXT,
  title TEXT,
  status TEXT NOT NULL DEFAULT 'lead',
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  lead_source TEXT,
  utm_source TEXT,
  utm_medium TEXT,
  utm_campaign TEXT,
  utm_content TEXT,
  utm_term TEXT,
  investment_capacity_cents INTEGER,
  preferred_asset_types TEXT,
  notes TEXT,
  email_opt_out INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contacts_status ON contacts(status);
CREATE INDEX IF NOT EXISTS idx_contacts_owner ON contacts(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_contacts_utm_source ON contacts(utm_source);
CREATE INDEX IF NOT EXISTS idx_contacts_capacity ON contacts(investment_capacity_cents);

CREATE TABLE IF NOT EXISTS investor_profiles (
  id TEXT PRIMARY KEY NOT NULL,
  contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
  profile_name TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  legal_name TEXT NOT NULL,
  tax_id_enc TEXT,
  tax_id_key_version INTEGER,
  tax_id_type TEXT,
  tax_id_last4 TEXT,
  address_line1 TEXT,
  address_line2 TEXT,
  city TEXT,
  state TEXT,
  postal_code TEXT,
  country TEXT NOT NULL DEFAULT 'US',
  distribution_preference TEXT NOT NULL DEFAULT 'ach',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investor_profiles_contact ON investor_profiles(contact_id);
CREATE INDEX IF NOT EXISTS idx_investor_profiles_tax_kv ON investor_profiles(tax_id_key_version);
CREATE INDEX IF NOT EXISTS idx_investor_profiles_entity_type ON investor_profiles(entity_type);

CREATE TABLE IF NOT EXISTS profile_shares (
  id TEXT PRIMARY KEY NOT NULL,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE CASCADE,
  shared_with_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  granted_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_profile_shares_profile ON profile_shares(profile_id);
CREATE INDEX IF NOT EXISTS idx_profile_shares_user ON profile_shares(shared_with_user_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_profile_shares_active_unique
  ON profile_shares(profile_id, shared_with_user_id)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS accreditations (
  id TEXT PRIMARY KEY NOT NULL,
  contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
  profile_id TEXT REFERENCES investor_profiles(id) ON DELETE SET NULL,
  rule_type TEXT NOT NULL,
  status TEXT NOT NULL,
  verifier_name TEXT,
  verified_at TEXT,
  expires_at TEXT,
  notes TEXT,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accreditations_contact ON accreditations(contact_id);
CREATE INDEX IF NOT EXISTS idx_accreditations_status ON accreditations(status);
CREATE INDEX IF NOT EXISTS idx_accreditations_expires ON accreditations(expires_at);

CREATE TABLE IF NOT EXISTS tags (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL UNIQUE,
  color TEXT NOT NULL DEFAULT '#10b981',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contact_tags (
  contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
  tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (contact_id, tag_id)
);

CREATE INDEX IF NOT EXISTS idx_contact_tags_tag ON contact_tags(tag_id);

CREATE TABLE IF NOT EXISTS offerings (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  entity_name TEXT,
  asset_type TEXT,
  location TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  offering_rule TEXT NOT NULL DEFAULT '506b',
  target_raise_cents INTEGER,
  minimum_investment_cents INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_offerings_status ON offerings(status);

CREATE TABLE IF NOT EXISTS offering_classes (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  preferred_return_bps INTEGER,
  description TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (offering_id, name)
);

CREATE INDEX IF NOT EXISTS idx_offering_classes_offering ON offering_classes(offering_id);

CREATE TABLE IF NOT EXISTS pipelines (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  is_default INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pipeline_stages (
  id TEXT PRIMARY KEY NOT NULL,
  pipeline_id TEXT NOT NULL REFERENCES pipelines(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  position INTEGER NOT NULL,
  color TEXT NOT NULL DEFAULT '#3b82f6',
  UNIQUE (pipeline_id, name)
);

CREATE INDEX IF NOT EXISTS idx_pipeline_stages_pipeline ON pipeline_stages(pipeline_id, position);

CREATE TABLE IF NOT EXISTS pipeline_entries (
  id TEXT PRIMARY KEY NOT NULL,
  pipeline_id TEXT NOT NULL REFERENCES pipelines(id) ON DELETE CASCADE,
  stage_id TEXT NOT NULL REFERENCES pipeline_stages(id) ON DELETE RESTRICT,
  contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
  offering_id TEXT REFERENCES offerings(id) ON DELETE SET NULL,
  target_commitment_cents INTEGER,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  position INTEGER NOT NULL DEFAULT 0,
  notes TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pipeline_entries_pipeline ON pipeline_entries(pipeline_id, stage_id);
CREATE INDEX IF NOT EXISTS idx_pipeline_entries_contact ON pipeline_entries(contact_id);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY NOT NULL,
  contact_id TEXT REFERENCES contacts(id) ON DELETE CASCADE,
  offering_id TEXT REFERENCES offerings(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'normal',
  due_at TEXT,
  assigned_to_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  completed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_due ON tasks(status, due_at);
CREATE INDEX IF NOT EXISTS idx_tasks_contact ON tasks(contact_id);
CREATE INDEX IF NOT EXISTS idx_tasks_assigned ON tasks(assigned_to_user_id);

CREATE TABLE IF NOT EXISTS activities (
  id TEXT PRIMARY KEY NOT NULL,
  contact_id TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
  offering_id TEXT REFERENCES offerings(id) ON DELETE SET NULL,
  activity_type TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT,
  occurred_at TEXT NOT NULL,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activities_contact_occurred ON activities(contact_id, occurred_at);

CREATE TABLE IF NOT EXISTS holdings (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE RESTRICT,
  offering_class_id TEXT REFERENCES offering_classes(id) ON DELETE SET NULL,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE RESTRICT,
  status TEXT NOT NULL DEFAULT 'active',
  committed_cents INTEGER NOT NULL DEFAULT 0 CHECK (committed_cents >= 0),
  funded_cents INTEGER NOT NULL DEFAULT 0 CHECK (funded_cents >= 0),
  ownership_bps INTEGER,
  units TEXT,
  invested_at TEXT,
  notes TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_holdings_offering ON holdings(offering_id);
CREATE INDEX IF NOT EXISTS idx_holdings_profile ON holdings(profile_id);
CREATE INDEX IF NOT EXISTS idx_holdings_status ON holdings(status);

CREATE TABLE IF NOT EXISTS transactions (
  id TEXT PRIMARY KEY NOT NULL,
  holding_id TEXT NOT NULL REFERENCES holdings(id) ON DELETE RESTRICT,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE RESTRICT,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE RESTRICT,
  tx_type TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  funded_delta_cents INTEGER NOT NULL DEFAULT 0,
  effective_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'posted',
  reference TEXT,
  memo TEXT,
  voided_at TEXT,
  void_token TEXT,
  post_token TEXT,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_transactions_holding ON transactions(holding_id, effective_date);
CREATE INDEX IF NOT EXISTS idx_transactions_offering ON transactions(offering_id, effective_date);
CREATE INDEX IF NOT EXISTS idx_transactions_profile ON transactions(profile_id, effective_date);

-- Seed default Investor Fundraising Pipeline
INSERT OR IGNORE INTO pipelines (id, name, description, is_default, created_at, updated_at)
VALUES (
  '00000000-0000-4000-8000-000000000101',
  'Investor Fundraising',
  'Default capital-raising pipeline from initial lead through funded LP.',
  1,
  '2026-01-01T00:00:00.000Z',
  '2026-01-01T00:00:00.000Z'
);

INSERT OR IGNORE INTO pipeline_stages (id, pipeline_id, name, position, color) VALUES
  ('00000000-0000-4000-8000-000000000201', '00000000-0000-4000-8000-000000000101', 'New Lead', 1, '#64748b'),
  ('00000000-0000-4000-8000-000000000202', '00000000-0000-4000-8000-000000000101', 'Qualified', 2, '#0ea5e9'),
  ('00000000-0000-4000-8000-000000000203', '00000000-0000-4000-8000-000000000101', 'Soft Commit', 3, '#f59e0b'),
  ('00000000-0000-4000-8000-000000000204', '00000000-0000-4000-8000-000000000101', 'Docs Sent', 4, '#8b5cf6'),
  ('00000000-0000-4000-8000-000000000205', '00000000-0000-4000-8000-000000000101', 'Funded', 5, '#10b981');

INSERT OR REPLACE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0003_crm_core_ledger', datetime('now'));
