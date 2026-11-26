import { sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * Minimal bootstrap metadata table for Commit 1 scaffold & migration verification.
 * Auth, key_versions, audit_logs, CRM, offerings, and document tables are added in Commits 3-7.
 */
export const systemMeta = sqliteTable("system_meta", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
  updatedAt: text("updated_at").notNull(),
});
