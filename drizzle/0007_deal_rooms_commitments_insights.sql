-- Commit 8: Deal Rooms (506(b) Private Gated & 506(c) Public), Custom Tabs,
-- Encrypted Asset Galleries, Investor/Tag Access Control, Soft Commitments Waitlist,
-- and Offering Insights (Views, Visit History & Interest Surveys).

CREATE TABLE IF NOT EXISTS deal_rooms (
  offering_id TEXT PRIMARY KEY NOT NULL REFERENCES offerings(id) ON DELETE CASCADE,
  visibility TEXT NOT NULL DEFAULT 'private_506b' CHECK (visibility IN ('private_506b', 'public_506c')),
  is_published INTEGER NOT NULL DEFAULT 0 CHECK (is_published IN (0, 1)),
  headline TEXT NOT NULL,
  summary_html TEXT NOT NULL DEFAULT '',
  target_irr_bps INTEGER,
  target_equity_multiple_bps INTEGER,
  hold_period_months INTEGER,
  minimum_investment_cents INTEGER,
  funding_deadline TEXT,
  allow_soft_commitments INTEGER NOT NULL DEFAULT 1 CHECK (allow_soft_commitments IN (0, 1)),
  waitlist_enabled INTEGER NOT NULL DEFAULT 1 CHECK (waitlist_enabled IN (0, 1)),
  survey_question TEXT,
  published_at TEXT,
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deal_rooms_visibility_pub ON deal_rooms(visibility, is_published);

CREATE TABLE IF NOT EXISTS deal_room_tabs (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  slug TEXT NOT NULL,
  body_html TEXT NOT NULL DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(offering_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_deal_room_tabs_offering ON deal_room_tabs(offering_id, sort_order);

CREATE TABLE IF NOT EXISTS deal_room_gallery (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  caption TEXT,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(offering_id, document_id)
);

CREATE INDEX IF NOT EXISTS idx_deal_room_gallery_offering ON deal_room_gallery(offering_id, sort_order);

-- Explicit sponsor opt-in allowlist of offering documents visible & downloadable through a deal room.
-- Prevents holder-only reports (e.g. quarterly_report) from being exposed when a deal room is published.
CREATE TABLE IF NOT EXISTS deal_room_documents (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  added_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  UNIQUE(offering_id, document_id)
);

CREATE INDEX IF NOT EXISTS idx_deal_room_documents_offering ON deal_room_documents(offering_id, sort_order);

CREATE TABLE IF NOT EXISTS deal_room_access (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  contact_id TEXT REFERENCES contacts(id) ON DELETE CASCADE,
  tag_id TEXT REFERENCES tags(id) ON DELETE CASCADE,
  granted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  CHECK ((contact_id IS NOT NULL AND tag_id IS NULL) OR (contact_id IS NULL AND tag_id IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_deal_room_access_contact
  ON deal_room_access(offering_id, contact_id)
  WHERE contact_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_deal_room_access_tag
  ON deal_room_access(offering_id, tag_id)
  WHERE tag_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS soft_commitments (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  contact_id TEXT REFERENCES contacts(id) ON DELETE SET NULL,
  profile_id TEXT REFERENCES investor_profiles(id) ON DELETE SET NULL,
  submitted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  prospect_name TEXT,
  prospect_email TEXT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  status TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted', 'waitlisted', 'approved', 'declined', 'withdrawn')),
  source TEXT NOT NULL DEFAULT 'portal' CHECK (source IN ('portal', 'public_506c')),
  accredited_attestation INTEGER NOT NULL DEFAULT 0 CHECK (accredited_attestation IN (0, 1)),
  notes TEXT,
  reviewed_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_soft_commitments_offering ON soft_commitments(offering_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_soft_commitments_user ON soft_commitments(submitted_by_user_id);

CREATE TABLE IF NOT EXISTS offering_views (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  contact_id TEXT REFERENCES contacts(id) ON DELETE SET NULL,
  tab_slug TEXT NOT NULL DEFAULT 'overview',
  duration_seconds INTEGER NOT NULL DEFAULT 0 CHECK (duration_seconds >= 0 AND duration_seconds <= 86400),
  source TEXT NOT NULL DEFAULT 'portal' CHECK (source IN ('portal', 'public_506c')),
  viewed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_offering_views_offering_time ON offering_views(offering_id, viewed_at DESC);
CREATE INDEX IF NOT EXISTS idx_offering_views_user ON offering_views(offering_id, user_id);

CREATE TABLE IF NOT EXISTS offering_survey_responses (
  id TEXT PRIMARY KEY NOT NULL,
  offering_id TEXT NOT NULL REFERENCES deal_rooms(offering_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  contact_id TEXT REFERENCES contacts(id) ON DELETE SET NULL,
  interest_level TEXT NOT NULL CHECK (interest_level IN ('high', 'medium', 'low', 'pass')),
  feedback TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(offering_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_offering_survey_offering ON offering_survey_responses(offering_id);

INSERT OR REPLACE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0007_deal_rooms_commitments_insights', datetime('now'));
