import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const FIRM_SETTINGS_ROW_UUID = "00000000-0000-4000-8000-000000000001";

export const systemMeta = sqliteTable("system_meta", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const firmSettings = sqliteTable("firm_settings", {
  id: text("id").primaryKey(),
  canonicalDomain: text("canonical_domain"),
  firmName: text("firm_name"),
  senderEmail: text("sender_email"),
  senderName: text("sender_name"),
  securityContactEmail: text("security_contact_email"),
  securityTxtExpiresAt: text("security_txt_expires_at"),
  turnstileSiteKey: text("turnstile_site_key"),
  turnstileSecretKeyEnc: text("turnstile_secret_key_enc"),
  turnstileSecretKeyVersion: integer("turnstile_secret_key_version"),
  emailPreviewOffConfirmed: integer("email_preview_off_confirmed").notNull().default(0),
  brandingPrimaryColor: text("branding_primary_color").notNull().default("#10b981"),
  setupStep: integer("setup_step").notNull().default(0),
  setupRecoveryConfirmedAt: text("setup_recovery_confirmed_at"),
  setupRecoveryFingerprint: text("setup_recovery_fingerprint"),
  setupTotpEmail: text("setup_totp_email"),
  setupTotpSecretEnc: text("setup_totp_secret_enc"),
  setupTotpSecretKeyVersion: integer("setup_totp_secret_key_version"),
  setupCompletedAt: text("setup_completed_at"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const keyVersions = sqliteTable("key_versions", {
  version: integer("version").primaryKey(),
  fingerprint: text("fingerprint").notNull().unique(),
  status: text("status").notNull(),
  recoveryConfirmedAt: text("recovery_confirmed_at"),
  createdAt: text("created_at").notNull(),
  activatedAt: text("activated_at"),
  retiredAt: text("retired_at"),
});

export const users = sqliteTable("users", {
  id: text("id").primaryKey(),
  email: text("email").notNull().unique(),
  fullName: text("full_name").notNull(),
  role: text("role").notNull(),
  passwordHash: text("password_hash").notNull(),
  totpSecretEnc: text("totp_secret_enc"),
  totpSecretKeyVersion: integer("totp_secret_key_version"),
  totpEnabled: integer("totp_enabled").notNull().default(0),
  totpEnrolledAt: text("totp_enrolled_at"),
  totpLastUsedStep: integer("totp_last_used_step"),
  totpFailedAttempts: integer("totp_failed_attempts").notNull().default(0),
  totpLockedAt: text("totp_locked_at"),
  emailOtpFailedAttempts: integer("email_otp_failed_attempts").notNull().default(0),
  emailOtpLockedUntil: text("email_otp_locked_until"),
  passkeyCount: integer("passkey_count").notNull().default(0),
  emailVerifiedAt: text("email_verified_at"),
  isActive: integer("is_active").notNull().default(1),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const recoveryCodes = sqliteTable("recovery_codes", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  codeHash: text("code_hash").notNull(),
  usedAt: text("used_at"),
  createdAt: text("created_at").notNull(),
});

export const sessions = sqliteTable("sessions", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  tokenHash: text("token_hash").notNull().unique(),
  mfaVerifiedAt: text("mfa_verified_at"),
  mfaAttempts: integer("mfa_attempts").notNull().default(0),
  stepUpVerifiedAt: text("step_up_verified_at"),
  stepUpMethod: text("step_up_method"),
  ipHash: text("ip_hash"),
  userAgent: text("user_agent"),
  lastSeenAt: text("last_seen_at").notNull(),
  idleExpiresAt: text("idle_expires_at").notNull(),
  absoluteExpiresAt: text("absolute_expires_at").notNull(),
  revokedAt: text("revoked_at"),
  createdAt: text("created_at").notNull(),
});

export const authTokens = sqliteTable("auth_tokens", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  purpose: text("purpose").notNull(),
  tokenHash: text("token_hash").notNull().unique(),
  expiresAt: text("expires_at").notNull(),
  usedAt: text("used_at"),
  attempts: integer("attempts").notNull().default(0),
  createdAt: text("created_at").notNull(),
});

export const auditLogs = sqliteTable("audit_logs", {
  seq: integer("seq").primaryKey(),
  keyVersion: integer("key_version").notNull(),
  prevHash: text("prev_hash").notNull(),
  entryHash: text("entry_hash").notNull(),
  timestamp: text("timestamp").notNull(),
  actorId: text("actor_id"),
  actorRole: text("actor_role"),
  action: text("action").notNull(),
  targetType: text("target_type").notNull(),
  targetId: text("target_id"),
  metadataJson: text("metadata_json").notNull(),
  rotationPrevMac: text("rotation_prev_mac"),
  rotationPrevKeyVersion: integer("rotation_prev_key_version"),
});
