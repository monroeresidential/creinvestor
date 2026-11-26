-- Commit 9: Multi-Tier Waterfalls, Capital Calls, Distribution Batches (with Commit 7
-- Bank/Address Fraud-Control Holds), Read-Only OAuth MCP Tokens, and Signed CRM Webhooks.

CREATE TABLE IF NOT EXISTS waterfall_models (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK (version >= 1),
  effective_from TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('european', 'american')),
  day_count TEXT NOT NULL DEFAULT 'actual_365' CHECK (day_count IN ('actual_365', '30_360')),
  compounding TEXT NOT NULL DEFAULT 'simple' CHECK (compounding IN ('simple', 'annual', 'quarterly')),
  tiers_json TEXT NOT NULL,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  UNIQUE(offering_id, version)
);

CREATE INDEX IF NOT EXISTS idx_waterfall_models_offering ON waterfall_models(offering_id, effective_from DESC);

CREATE TABLE IF NOT EXISTS waterfall_runs (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  waterfall_model_id TEXT NOT NULL REFERENCES waterfall_models(id) ON DELETE RESTRICT,
  as_of_date TEXT NOT NULL,
  distributable_cents INTEGER NOT NULL CHECK (distributable_cents > 0),
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'finalized')),
  total_lp_cents INTEGER NOT NULL CHECK (total_lp_cents >= 0),
  total_gp_cents INTEGER NOT NULL CHECK (total_gp_cents >= 0),
  summary_json TEXT NOT NULL,
  finalized_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  finalized_at TEXT,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waterfall_runs_offering ON waterfall_runs(offering_id, created_at DESC);

CREATE TABLE IF NOT EXISTS waterfall_allocations (
  id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL REFERENCES waterfall_runs(id) ON DELETE CASCADE,
  holding_id TEXT REFERENCES holdings(id) ON DELETE RESTRICT,
  profile_id TEXT REFERENCES investor_profiles(id) ON DELETE RESTRICT,
  recipient_role TEXT NOT NULL CHECK (recipient_role IN ('lp', 'gp', 'co_gp')),
  recipient_label TEXT NOT NULL,
  tier_index INTEGER NOT NULL,
  tier_type TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waterfall_allocations_run ON waterfall_allocations(run_id, tier_index);

-- Database-level immutability guards for finalized waterfall runs & their allocations (Nit #4)
CREATE TRIGGER IF NOT EXISTS trg_waterfall_runs_no_update_finalized
BEFORE UPDATE ON waterfall_runs
WHEN OLD.status = 'finalized'
BEGIN
  SELECT RAISE(ABORT, 'Finalized waterfall runs are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_waterfall_runs_no_delete_finalized
BEFORE DELETE ON waterfall_runs
WHEN OLD.status = 'finalized'
BEGIN
  SELECT RAISE(ABORT, 'Finalized waterfall runs cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_waterfall_allocations_no_insert_finalized
BEFORE INSERT ON waterfall_allocations
WHEN EXISTS (SELECT 1 FROM waterfall_runs WHERE id = NEW.run_id AND status = 'finalized')
BEGIN
  SELECT RAISE(ABORT, 'Cannot add allocations to a finalized waterfall run');
END;

CREATE TRIGGER IF NOT EXISTS trg_waterfall_allocations_no_update_finalized
BEFORE UPDATE ON waterfall_allocations
WHEN EXISTS (SELECT 1 FROM waterfall_runs WHERE id = OLD.run_id AND status = 'finalized')
BEGIN
  SELECT RAISE(ABORT, 'Allocations of a finalized waterfall run are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_waterfall_allocations_no_delete_finalized
BEFORE DELETE ON waterfall_allocations
WHEN EXISTS (SELECT 1 FROM waterfall_runs WHERE id = OLD.run_id AND status = 'finalized')
BEGIN
  SELECT RAISE(ABORT, 'Allocations of a finalized waterfall run cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS capital_calls (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  offering_class_id TEXT REFERENCES offering_classes(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  call_date TEXT NOT NULL,
  due_date TEXT NOT NULL,
  total_called_cents INTEGER NOT NULL CHECK (total_called_cents > 0),
  status TEXT NOT NULL DEFAULT 'issued' CHECK (status IN ('issued', 'partially_funded', 'funded', 'cancelled')),
  notes TEXT,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_capital_calls_offering ON capital_calls(offering_id, call_date DESC);

CREATE TABLE IF NOT EXISTS capital_call_items (
  id TEXT PRIMARY KEY NOT NULL,
  capital_call_id TEXT NOT NULL REFERENCES capital_calls(id) ON DELETE CASCADE,
  holding_id TEXT NOT NULL REFERENCES holdings(id) ON DELETE RESTRICT,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE RESTRICT,
  called_cents INTEGER NOT NULL CHECK (called_cents > 0),
  funded_cents INTEGER NOT NULL DEFAULT 0 CHECK (funded_cents >= 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'partial', 'funded', 'cancelled')),
  last_transaction_id TEXT REFERENCES transactions(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(capital_call_id, holding_id)
);

CREATE INDEX IF NOT EXISTS idx_capital_call_items_call ON capital_call_items(capital_call_id);

CREATE TABLE IF NOT EXISTS distribution_batches (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  waterfall_run_id TEXT UNIQUE REFERENCES waterfall_runs(id) ON DELETE RESTRICT,
  effective_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'executed')),
  total_cents INTEGER NOT NULL CHECK (total_cents > 0),
  released_cents INTEGER NOT NULL DEFAULT 0 CHECK (released_cents >= 0),
  held_cents INTEGER NOT NULL DEFAULT 0 CHECK (held_cents >= 0),
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  executed_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  executed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_distribution_batches_offering ON distribution_batches(offering_id, created_at DESC);

CREATE TABLE IF NOT EXISTS distribution_batch_items (
  id TEXT PRIMARY KEY NOT NULL,
  batch_id TEXT NOT NULL REFERENCES distribution_batches(id) ON DELETE CASCADE,
  holding_id TEXT NOT NULL REFERENCES holdings(id) ON DELETE RESTRICT,
  profile_id TEXT NOT NULL REFERENCES investor_profiles(id) ON DELETE RESTRICT,
  bank_account_id TEXT REFERENCES bank_accounts(id) ON DELETE SET NULL,
  payout_method TEXT NOT NULL CHECK (payout_method IN ('ach', 'check', 'reinvest')),
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  roc_cents INTEGER NOT NULL DEFAULT 0 CHECK (roc_cents >= 0 AND roc_cents <= amount_cents),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'released', 'held_fraud_control')),
  hold_reason TEXT,
  transaction_id TEXT REFERENCES transactions(id) ON DELETE SET NULL,
  roc_transaction_id TEXT REFERENCES transactions(id) ON DELETE SET NULL,
  released_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(batch_id, holding_id)
);

CREATE INDEX IF NOT EXISTS idx_distribution_batch_items_batch ON distribution_batch_items(batch_id, status);

CREATE TABLE IF NOT EXISTS oauth_mcp_tokens (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  token_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes_json TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  expires_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_mcp_auth_codes (
  id TEXT PRIMARY KEY NOT NULL,
  code_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256' CHECK (code_challenge_method = 'S256'),
  created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  target_url TEXT NOT NULL,
  events_json TEXT NOT NULL,
  signing_secret_enc TEXT NOT NULL,
  signing_secret_key_version INTEGER NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhooks_kv ON webhooks(signing_secret_key_version);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY NOT NULL,
  webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('delivered', 'failed')),
  http_status INTEGER,
  error_message TEXT,
  delivered_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_hook ON webhook_deliveries(webhook_id, delivered_at DESC);

INSERT OR REPLACE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0008_waterfalls_calls_mcp_webhooks', datetime('now'));
