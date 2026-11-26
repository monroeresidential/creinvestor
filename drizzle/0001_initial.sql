-- Initial bootstrap schema for CREInvestor
CREATE TABLE IF NOT EXISTS system_meta (
  key TEXT PRIMARY KEY NOT NULL,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO system_meta (key, value, updated_at)
VALUES ('schema_version', '0001_initial', '2026-11-26T00:00:00.000Z');
