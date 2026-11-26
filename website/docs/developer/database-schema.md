---
id: database-schema
title: Database Schema & Migrations
sidebar_position: 4
---

# Database Schema & D1 Migrations

CREInvestor uses **Cloudflare D1 (SQLite)** with Drizzle ORM schema definitions in `src/server/db/schema.ts` and 8 sequential SQL migrations in `drizzle/`:

| Migration | Tables & Triggers Introduced |
| --- | --- |
| `0001_initial_scaffold.sql` | `system_meta`, `firm_settings`, `key_versions` |
| `0002_auth_policy_audit.sql` | `users`, `sessions`, `auth_tokens`, `recovery_codes`, `audit_logs` |
| `0003_crm_core_ledger.sql` | `contacts`, `investor_profiles`, `profile_shares`, `accreditations`, `tags`, `contact_tags`, `pipelines`, `pipeline_stages`, `pipeline_entries`, `tasks`, `activities`, `offerings`, `offering_classes`, `holdings`, `transactions` |
| `0004_updates_email_docs_portal.sql` | `investor_invites`, `email_preferences`, `email_unsubscribe_tokens`, `investor_updates`, `update_deliveries`, `documents` |
| `0005_tax_center_backups.sql` | `tax_requests`, `backup_runs` (+ tax document columns/indexes) |
| `0006_portal_passkeys_bank_inbound.sql` | `webauthn_credentials`, `webauthn_challenges`, `bank_accounts`, `user_admin_recoveries`, `email_change_requests`, `inbound_emails` |
| `0007_deal_rooms_commitments_insights.sql` | `deal_rooms`, `deal_room_tabs`, `deal_room_assets`, `deal_room_documents`, `deal_room_access`, `soft_commitments`, `deal_room_views`, `deal_room_surveys` |
| `0008_waterfalls_calls_mcp_webhooks.sql` | `waterfall_models`, `waterfall_runs`, `waterfall_allocations`, `capital_calls`, `capital_call_items`, `distribution_batches`, `distribution_batch_items`, `oauth_mcp_tokens`, `oauth_mcp_auth_codes`, `webhooks`, `webhook_deliveries` + immutability triggers on finalized waterfall runs & allocations |

## D1 Engineering Guardrails

1. **Always Use Primary Session**: Every handler obtains D1 via `primaryDb(c.env.DB)` (`DB.withSession("first-primary")`) so read-after-write consistency is guaranteed across sessions, step-up checks, CAS updates, and ledger mutations.
2. **100-Parameter SQL Bind Limit**: Cloudflare D1 enforces a hard cap of 100 bound parameters per SQL statement. All dynamic `IN (...)` queries chunk arrays into slices of `<= 80` parameters.
3. **Single-Transaction Atomic `db.batch([...])` CAS**:
   - All financial state transitions (transaction posting/voiding, capital-call funding, distribution batch execution & hold release, bank verification, passkey `sign_count` increments, OAuth auth-code consumption) execute in a single `db.batch([...])` with conditional `WHERE` / `EXISTS` predicates so concurrent requests never double-post or partially commit.
   - Foreign-key insertion order is respected inside batches (e.g., inserting `transactions` before setting `capital_call_items.last_transaction_id` or `distribution_batch_items.transaction_id` / `roc_transaction_id`).
4. **Database Immutability Triggers**:
   - `trg_waterfall_runs_no_update_finalized`, `trg_waterfall_runs_no_delete_finalized`, and `trg_waterfall_allocations_no_{insert,update,delete}_finalized` enforce immutability of finalized waterfall runs at the SQLite layer.
5. **Backup Table Inclusion**:
   - All durable domain tables are listed in `BACKUP_EXPORT_TABLES` (`src/server/security/backup-service.ts`). Ephemeral/bearer-credential tables (`sessions`, `auth_tokens`, `webauthn_challenges`, `email_unsubscribe_tokens`, `email_change_requests`, `oauth_mcp_tokens`, `oauth_mcp_auth_codes`, `backup_runs`) are intentionally excluded from off-site JSONL exports.
