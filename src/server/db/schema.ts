import { integer, primaryKey, sqliteTable, text } from "drizzle-orm/sqlite-core";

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
  emailSenderDegradedAt: text("email_sender_degraded_at"),
  emailSenderDegradedReason: text("email_sender_degraded_reason"),
  bankCoolingOffHours: integer("bank_cooling_off_hours").notNull().default(72),
  inboundReplyDomain: text("inbound_reply_domain"),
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

export const contacts = sqliteTable("contacts", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .unique()
    .references(() => users.id, { onDelete: "set null" }),
  firstName: text("first_name").notNull(),
  lastName: text("last_name").notNull(),
  fullName: text("full_name").notNull(),
  email: text("email").notNull().unique(),
  phone: text("phone"),
  company: text("company"),
  title: text("title"),
  status: text("status").notNull().default("lead"),
  ownerUserId: text("owner_user_id").references(() => users.id, { onDelete: "set null" }),
  leadSource: text("lead_source"),
  utmSource: text("utm_source"),
  utmMedium: text("utm_medium"),
  utmCampaign: text("utm_campaign"),
  utmContent: text("utm_content"),
  utmTerm: text("utm_term"),
  investmentCapacityCents: integer("investment_capacity_cents"),
  preferredAssetTypes: text("preferred_asset_types"),
  notes: text("notes"),
  emailOptOut: integer("email_opt_out").notNull().default(0),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const investorProfiles = sqliteTable("investor_profiles", {
  id: text("id").primaryKey(),
  contactId: text("contact_id")
    .notNull()
    .references(() => contacts.id, { onDelete: "cascade" }),
  profileName: text("profile_name").notNull(),
  entityType: text("entity_type").notNull(),
  legalName: text("legal_name").notNull(),
  taxIdEnc: text("tax_id_enc"),
  taxIdKeyVersion: integer("tax_id_key_version"),
  taxIdType: text("tax_id_type"),
  taxIdLast4: text("tax_id_last4"),
  addressLine1: text("address_line1"),
  addressLine2: text("address_line2"),
  city: text("city"),
  state: text("state"),
  postalCode: text("postal_code"),
  country: text("country").notNull().default("US"),
  distributionPreference: text("distribution_preference").notNull().default("ach"),
  payoutAddressCoolingOffUntil: text("payout_address_cooling_off_until"),
  isActive: integer("is_active").notNull().default(1),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const profileShares = sqliteTable("profile_shares", {
  id: text("id").primaryKey(),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "cascade" }),
  sharedWithUserId: text("shared_with_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  permission: text("permission").notNull(),
  grantedByUserId: text("granted_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "restrict" }),
  revokedAt: text("revoked_at"),
  createdAt: text("created_at").notNull(),
});

export const accreditations = sqliteTable("accreditations", {
  id: text("id").primaryKey(),
  contactId: text("contact_id")
    .notNull()
    .references(() => contacts.id, { onDelete: "cascade" }),
  profileId: text("profile_id").references(() => investorProfiles.id, { onDelete: "set null" }),
  ruleType: text("rule_type").notNull(),
  status: text("status").notNull(),
  verifierName: text("verifier_name"),
  verifiedAt: text("verified_at"),
  expiresAt: text("expires_at"),
  notes: text("notes"),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const tags = sqliteTable("tags", {
  id: text("id").primaryKey(),
  name: text("name").notNull().unique(),
  color: text("color").notNull().default("#10b981"),
  createdAt: text("created_at").notNull(),
});

export const contactTags = sqliteTable(
  "contact_tags",
  {
    contactId: text("contact_id")
      .notNull()
      .references(() => contacts.id, { onDelete: "cascade" }),
    tagId: text("tag_id")
      .notNull()
      .references(() => tags.id, { onDelete: "cascade" }),
    createdAt: text("created_at").notNull(),
  },
  (table) => [primaryKey({ columns: [table.contactId, table.tagId] })]
);

export const offerings = sqliteTable("offerings", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull().unique(),
  entityName: text("entity_name"),
  assetType: text("asset_type"),
  location: text("location"),
  status: text("status").notNull().default("open"),
  offeringRule: text("offering_rule").notNull().default("506b"),
  targetRaiseCents: integer("target_raise_cents"),
  minimumInvestmentCents: integer("minimum_investment_cents"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const offeringClasses = sqliteTable("offering_classes", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  preferredReturnBps: integer("preferred_return_bps"),
  description: text("description"),
  createdAt: text("created_at").notNull(),
});

export const pipelines = sqliteTable("pipelines", {
  id: text("id").primaryKey(),
  name: text("name").notNull().unique(),
  description: text("description"),
  isDefault: integer("is_default").notNull().default(0),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const pipelineStages = sqliteTable("pipeline_stages", {
  id: text("id").primaryKey(),
  pipelineId: text("pipeline_id")
    .notNull()
    .references(() => pipelines.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  position: integer("position").notNull(),
  color: text("color").notNull().default("#3b82f6"),
});

export const pipelineEntries = sqliteTable("pipeline_entries", {
  id: text("id").primaryKey(),
  pipelineId: text("pipeline_id")
    .notNull()
    .references(() => pipelines.id, { onDelete: "cascade" }),
  stageId: text("stage_id")
    .notNull()
    .references(() => pipelineStages.id, { onDelete: "restrict" }),
  contactId: text("contact_id")
    .notNull()
    .references(() => contacts.id, { onDelete: "cascade" }),
  offeringId: text("offering_id").references(() => offerings.id, { onDelete: "set null" }),
  targetCommitmentCents: integer("target_commitment_cents"),
  ownerUserId: text("owner_user_id").references(() => users.id, { onDelete: "set null" }),
  position: integer("position").notNull().default(0),
  notes: text("notes"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const tasks = sqliteTable("tasks", {
  id: text("id").primaryKey(),
  contactId: text("contact_id").references(() => contacts.id, { onDelete: "cascade" }),
  offeringId: text("offering_id").references(() => offerings.id, { onDelete: "set null" }),
  title: text("title").notNull(),
  description: text("description"),
  status: text("status").notNull().default("open"),
  priority: text("priority").notNull().default("normal"),
  dueAt: text("due_at"),
  assignedToUserId: text("assigned_to_user_id").references(() => users.id, { onDelete: "set null" }),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  completedAt: text("completed_at"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const activities = sqliteTable("activities", {
  id: text("id").primaryKey(),
  contactId: text("contact_id")
    .notNull()
    .references(() => contacts.id, { onDelete: "cascade" }),
  offeringId: text("offering_id").references(() => offerings.id, { onDelete: "set null" }),
  activityType: text("activity_type").notNull(),
  subject: text("subject").notNull(),
  body: text("body"),
  occurredAt: text("occurred_at").notNull(),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
});

export const holdings = sqliteTable("holdings", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "restrict" }),
  offeringClassId: text("offering_class_id").references(() => offeringClasses.id, {
    onDelete: "set null",
  }),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "restrict" }),
  status: text("status").notNull().default("active"),
  committedCents: integer("committed_cents").notNull().default(0),
  fundedCents: integer("funded_cents").notNull().default(0),
  ownershipBps: integer("ownership_bps"),
  units: text("units"),
  investedAt: text("invested_at"),
  notes: text("notes"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const transactions = sqliteTable("transactions", {
  id: text("id").primaryKey(),
  holdingId: text("holding_id")
    .notNull()
    .references(() => holdings.id, { onDelete: "restrict" }),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "restrict" }),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "restrict" }),
  txType: text("tx_type").notNull(),
  amountCents: integer("amount_cents").notNull(),
  fundedDeltaCents: integer("funded_delta_cents").notNull().default(0),
  effectiveDate: text("effective_date").notNull(),
  status: text("status").notNull().default("posted"),
  reference: text("reference"),
  memo: text("memo"),
  voidedAt: text("voided_at"),
  voidToken: text("void_token"),
  postToken: text("post_token"),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
});

export const documents = sqliteTable("documents", {
  id: text("id").primaryKey(),
  r2Key: text("r2_key").notNull().unique(),
  category: text("category").notNull(),
  title: text("title").notNull(),
  filename: text("filename").notNull(),
  contentType: text("content_type").notNull(),
  plaintextSizeBytes: integer("plaintext_size_bytes").notNull(),
  ciphertextSizeBytes: integer("ciphertext_size_bytes").notNull(),
  ciphertextSha256: text("ciphertext_sha256").notNull(),
  wrappedDek: text("wrapped_dek").notNull(),
  dekKeyVersion: integer("dek_key_version").notNull(),
  metaMac: text("meta_mac").notNull(),
  metaMacKeyVersion: integer("meta_mac_key_version").notNull(),
  profileId: text("profile_id").references(() => investorProfiles.id, { onDelete: "restrict" }),
  offeringId: text("offering_id").references(() => offerings.id, { onDelete: "set null" }),
  taxYear: integer("tax_year"),
  uploadedByUserId: text("uploaded_by_user_id").references(() => users.id, { onDelete: "set null" }),
  softDeletedAt: text("soft_deleted_at"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const investorUpdates = sqliteTable("investor_updates", {
  id: text("id").primaryKey(),
  title: text("title").notNull(),
  subject: text("subject").notNull(),
  bodyHtml: text("body_html").notNull(),
  bodyText: text("body_text").notNull(),
  audienceType: text("audience_type").notNull(),
  offeringId: text("offering_id").references(() => offerings.id, { onDelete: "set null" }),
  tagId: text("tag_id").references(() => tags.id, { onDelete: "set null" }),
  includePerformanceSummary: integer("include_performance_summary").notNull().default(0),
  emailDeliveryMode: text("email_delivery_mode").notNull().default("notification_only"),
  status: text("status").notNull().default("draft"),
  publishedAt: text("published_at"),
  publishedByUserId: text("published_by_user_id").references(() => users.id, {
    onDelete: "set null",
  }),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const updateAttachments = sqliteTable(
  "update_attachments",
  {
    updateId: text("update_id")
      .notNull()
      .references(() => investorUpdates.id, { onDelete: "cascade" }),
    documentId: text("document_id")
      .notNull()
      .references(() => documents.id, { onDelete: "cascade" }),
    createdAt: text("created_at").notNull(),
  },
  (table) => [primaryKey({ columns: [table.updateId, table.documentId] })]
);

export const emailDeliveries = sqliteTable("email_deliveries", {
  id: text("id").primaryKey(),
  updateId: text("update_id").references(() => investorUpdates.id, { onDelete: "cascade" }),
  documentId: text("document_id").references(() => documents.id, { onDelete: "set null" }),
  notificationType: text("notification_type").notNull().default("investor_update"),
  contactId: text("contact_id").references(() => contacts.id, { onDelete: "set null" }),
  recipientEmail: text("recipient_email").notNull(),
  listType: text("list_type").notNull().default("investor_updates"),
  status: text("status").notNull().default("queued"),
  attempts: integer("attempts").notNull().default(0),
  lastErrorCode: text("last_error_code"),
  lastErrorMessage: text("last_error_message"),
  providerMessageId: text("provider_message_id"),
  nextRetryAt: text("next_retry_at"),
  queuedAt: text("queued_at").notNull(),
  sentAt: text("sent_at"),
  updatedAt: text("updated_at").notNull(),
});

export const emailUnsubscribes = sqliteTable("email_unsubscribes", {
  id: text("id").primaryKey(),
  email: text("email").notNull(),
  listType: text("list_type").notNull(),
  source: text("source").notNull(),
  unsubscribedAt: text("unsubscribed_at").notNull(),
});

export const emailUnsubscribeTokens = sqliteTable("email_unsubscribe_tokens", {
  id: text("id").primaryKey(),
  tokenHash: text("token_hash").notNull().unique(),
  email: text("email").notNull(),
  listType: text("list_type").notNull(),
  purpose: text("purpose").notNull(),
  expiresAt: text("expires_at").notNull(),
  createdAt: text("created_at").notNull(),
});

export const investorInvites = sqliteTable("investor_invites", {
  id: text("id").primaryKey(),
  contactId: text("contact_id")
    .notNull()
    .references(() => contacts.id, { onDelete: "cascade" }),
  email: text("email").notNull(),
  tokenHash: text("token_hash").notNull().unique(),
  invitedByUserId: text("invited_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "restrict" }),
  expiresAt: text("expires_at").notNull(),
  acceptedAt: text("accepted_at"),
  revokedAt: text("revoked_at"),
  createdAt: text("created_at").notNull(),
});

export const taxExpectations = sqliteTable("tax_expectations", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "cascade" }),
  taxYear: integer("tax_year").notNull(),
  expectedDeliveryDate: text("expected_delivery_date"),
  status: text("status").notNull().default("pending"),
  notes: text("notes"),
  updatedByUserId: text("updated_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const taxDocumentRequests = sqliteTable("tax_document_requests", {
  id: text("id").primaryKey(),
  requestedByUserId: text("requested_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "cascade" }),
  offeringId: text("offering_id").references(() => offerings.id, { onDelete: "set null" }),
  taxYear: integer("tax_year").notNull(),
  documentType: text("document_type").notNull().default("tax_k1"),
  notes: text("notes"),
  status: text("status").notNull().default("open"),
  resolvedByUserId: text("resolved_by_user_id").references(() => users.id, { onDelete: "set null" }),
  resolvedAt: text("resolved_at"),
  resolutionNote: text("resolution_note"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const backupRuns = sqliteTable("backup_runs", {
  id: text("id").primaryKey(),
  triggerType: text("trigger_type").notNull(),
  status: text("status").notNull(),
  r2Prefix: text("r2_prefix").notNull(),
  manifestKey: text("manifest_key"),
  tableCount: integer("table_count").notNull().default(0),
  totalRows: integer("total_rows").notNull().default(0),
  totalBytes: integer("total_bytes").notNull().default(0),
  errorMessage: text("error_message"),
  startedAt: text("started_at").notNull(),
  completedAt: text("completed_at"),
});

export const bankAccounts = sqliteTable("bank_accounts", {
  id: text("id").primaryKey(),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "cascade" }),
  bankName: text("bank_name").notNull(),
  accountHolderName: text("account_holder_name").notNull(),
  accountType: text("account_type").notNull(),
  routingNumberEnc: text("routing_number_enc").notNull(),
  accountNumberEnc: text("account_number_enc").notNull(),
  bankKeyVersion: integer("bank_key_version").notNull(),
  routingLast4: text("routing_last4").notNull(),
  accountLast4: text("account_last4").notNull(),
  status: text("status").notNull().default("active"),
  enteredByUserId: text("entered_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "restrict" }),
  enteredByRole: text("entered_by_role").notNull(),
  sponsorDelegateUserId: text("sponsor_delegate_user_id").references(() => users.id, {
    onDelete: "set null",
  }),
  verifiedByUserId: text("verified_by_user_id").references(() => users.id, { onDelete: "set null" }),
  verifiedAt: text("verified_at"),
  coolingOffUntil: text("cooling_off_until").notNull(),
  version: integer("version").notNull().default(1),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const passkeys = sqliteTable("passkeys", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  credentialId: text("credential_id").notNull().unique(),
  publicKeySpkiB64: text("public_key_spki_b64").notNull(),
  algorithm: integer("algorithm").notNull(),
  signCount: integer("sign_count").notNull().default(0),
  nickname: text("nickname").notNull(),
  transportsJson: text("transports_json"),
  lastUsedAt: text("last_used_at"),
  createdAt: text("created_at").notNull(),
});

export const webauthnChallenges = sqliteTable("webauthn_challenges", {
  id: text("id").primaryKey(),
  userId: text("user_id").references(() => users.id, { onDelete: "cascade" }),
  purpose: text("purpose").notNull(),
  challenge: text("challenge").notNull().unique(),
  expiresAt: text("expires_at").notNull(),
  consumedAt: text("consumed_at"),
  createdAt: text("created_at").notNull(),
});

export const emailChangeRequests = sqliteTable("email_change_requests", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  oldEmail: text("old_email").notNull(),
  newEmail: text("new_email").notNull(),
  oldTokenHash: text("old_token_hash").notNull().unique(),
  newTokenHash: text("new_token_hash").notNull().unique(),
  oldConfirmedAt: text("old_confirmed_at"),
  newConfirmedAt: text("new_confirmed_at"),
  completedAt: text("completed_at"),
  expiresAt: text("expires_at").notNull(),
  createdAt: text("created_at").notNull(),
});

export const userAdminRecoveries = sqliteTable("user_admin_recoveries", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  recoveredByUserId: text("recovered_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "restrict" }),
  action: text("action").notNull(),
  createdAt: text("created_at").notNull(),
});

export const dealRooms = sqliteTable("deal_rooms", {
  offeringId: text("offering_id")
    .primaryKey()
    .references(() => offerings.id, { onDelete: "cascade" }),
  visibility: text("visibility").notNull().default("private_506b"),
  isPublished: integer("is_published").notNull().default(0),
  headline: text("headline").notNull(),
  summaryHtml: text("summary_html").notNull().default(""),
  targetIrrBps: integer("target_irr_bps"),
  targetEquityMultipleBps: integer("target_equity_multiple_bps"),
  holdPeriodMonths: integer("hold_period_months"),
  minimumInvestmentCents: integer("minimum_investment_cents"),
  fundingDeadline: text("funding_deadline"),
  allowSoftCommitments: integer("allow_soft_commitments").notNull().default(1),
  waitlistEnabled: integer("waitlist_enabled").notNull().default(1),
  surveyQuestion: text("survey_question"),
  publishedAt: text("published_at"),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const dealRoomTabs = sqliteTable("deal_room_tabs", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  title: text("title").notNull(),
  slug: text("slug").notNull(),
  bodyHtml: text("body_html").notNull().default(""),
  sortOrder: integer("sort_order").notNull().default(0),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const dealRoomGallery = sqliteTable("deal_room_gallery", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  documentId: text("document_id")
    .notNull()
    .references(() => documents.id, { onDelete: "cascade" }),
  caption: text("caption"),
  sortOrder: integer("sort_order").notNull().default(0),
  createdAt: text("created_at").notNull(),
});

export const dealRoomDocuments = sqliteTable("deal_room_documents", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  documentId: text("document_id")
    .notNull()
    .references(() => documents.id, { onDelete: "cascade" }),
  sortOrder: integer("sort_order").notNull().default(0),
  addedByUserId: text("added_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
});

export const dealRoomAccess = sqliteTable("deal_room_access", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  contactId: text("contact_id").references(() => contacts.id, { onDelete: "cascade" }),
  tagId: text("tag_id").references(() => tags.id, { onDelete: "cascade" }),
  grantedByUserId: text("granted_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
});

export const softCommitments = sqliteTable("soft_commitments", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  contactId: text("contact_id").references(() => contacts.id, { onDelete: "set null" }),
  profileId: text("profile_id").references(() => investorProfiles.id, { onDelete: "set null" }),
  submittedByUserId: text("submitted_by_user_id").references(() => users.id, { onDelete: "set null" }),
  prospectName: text("prospect_name"),
  prospectEmail: text("prospect_email"),
  amountCents: integer("amount_cents").notNull(),
  status: text("status").notNull().default("submitted"),
  source: text("source").notNull().default("portal"),
  accreditedAttestation: integer("accredited_attestation").notNull().default(0),
  notes: text("notes"),
  reviewedByUserId: text("reviewed_by_user_id").references(() => users.id, { onDelete: "set null" }),
  reviewedAt: text("reviewed_at"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const offeringViews = sqliteTable("offering_views", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  userId: text("user_id").references(() => users.id, { onDelete: "set null" }),
  contactId: text("contact_id").references(() => contacts.id, { onDelete: "set null" }),
  tabSlug: text("tab_slug").notNull().default("overview"),
  durationSeconds: integer("duration_seconds").notNull().default(0),
  source: text("source").notNull().default("portal"),
  viewedAt: text("viewed_at").notNull(),
});

export const offeringSurveyResponses = sqliteTable("offering_survey_responses", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => dealRooms.offeringId, { onDelete: "cascade" }),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  contactId: text("contact_id").references(() => contacts.id, { onDelete: "set null" }),
  interestLevel: text("interest_level").notNull(),
  feedback: text("feedback"),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const waterfallModels = sqliteTable("waterfall_models", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "cascade" }),
  version: integer("version").notNull(),
  effectiveFrom: text("effective_from").notNull(),
  mode: text("mode").notNull(),
  dayCount: text("day_count").notNull().default("actual_365"),
  compounding: text("compounding").notNull().default("simple"),
  tiersJson: text("tiers_json").notNull(),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
});

export const waterfallRuns = sqliteTable("waterfall_runs", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "cascade" }),
  waterfallModelId: text("waterfall_model_id")
    .notNull()
    .references(() => waterfallModels.id, { onDelete: "restrict" }),
  asOfDate: text("as_of_date").notNull(),
  distributableCents: integer("distributable_cents").notNull(),
  status: text("status").notNull().default("draft"),
  totalLpCents: integer("total_lp_cents").notNull(),
  totalGpCents: integer("total_gp_cents").notNull(),
  summaryJson: text("summary_json").notNull(),
  finalizedByUserId: text("finalized_by_user_id").references(() => users.id, { onDelete: "set null" }),
  finalizedAt: text("finalized_at"),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
});

export const waterfallAllocations = sqliteTable("waterfall_allocations", {
  id: text("id").primaryKey(),
  runId: text("run_id")
    .notNull()
    .references(() => waterfallRuns.id, { onDelete: "cascade" }),
  holdingId: text("holding_id").references(() => holdings.id, { onDelete: "restrict" }),
  profileId: text("profile_id").references(() => investorProfiles.id, { onDelete: "restrict" }),
  recipientRole: text("recipient_role").notNull(),
  recipientLabel: text("recipient_label").notNull(),
  tierIndex: integer("tier_index").notNull(),
  tierType: text("tier_type").notNull(),
  amountCents: integer("amount_cents").notNull(),
  createdAt: text("created_at").notNull(),
});

export const capitalCalls = sqliteTable("capital_calls", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "cascade" }),
  offeringClassId: text("offering_class_id").references(() => offeringClasses.id, {
    onDelete: "set null",
  }),
  title: text("title").notNull(),
  callDate: text("call_date").notNull(),
  dueDate: text("due_date").notNull(),
  totalCalledCents: integer("total_called_cents").notNull(),
  status: text("status").notNull().default("issued"),
  notes: text("notes"),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const capitalCallItems = sqliteTable("capital_call_items", {
  id: text("id").primaryKey(),
  capitalCallId: text("capital_call_id")
    .notNull()
    .references(() => capitalCalls.id, { onDelete: "cascade" }),
  holdingId: text("holding_id")
    .notNull()
    .references(() => holdings.id, { onDelete: "restrict" }),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "restrict" }),
  calledCents: integer("called_cents").notNull(),
  fundedCents: integer("funded_cents").notNull().default(0),
  status: text("status").notNull().default("pending"),
  lastTransactionId: text("last_transaction_id").references(() => transactions.id, {
    onDelete: "set null",
  }),
  updatedAt: text("updated_at").notNull(),
});

export const distributionBatches = sqliteTable("distribution_batches", {
  id: text("id").primaryKey(),
  offeringId: text("offering_id")
    .notNull()
    .references(() => offerings.id, { onDelete: "cascade" }),
  waterfallRunId: text("waterfall_run_id")
    .unique()
    .references(() => waterfallRuns.id, { onDelete: "restrict" }),
  effectiveDate: text("effective_date").notNull(),
  status: text("status").notNull().default("draft"),
  totalCents: integer("total_cents").notNull(),
  releasedCents: integer("released_cents").notNull().default(0),
  heldCents: integer("held_cents").notNull().default(0),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  executedByUserId: text("executed_by_user_id").references(() => users.id, { onDelete: "set null" }),
  executedAt: text("executed_at"),
  createdAt: text("created_at").notNull(),
});

export const distributionBatchItems = sqliteTable("distribution_batch_items", {
  id: text("id").primaryKey(),
  batchId: text("batch_id")
    .notNull()
    .references(() => distributionBatches.id, { onDelete: "cascade" }),
  holdingId: text("holding_id")
    .notNull()
    .references(() => holdings.id, { onDelete: "restrict" }),
  profileId: text("profile_id")
    .notNull()
    .references(() => investorProfiles.id, { onDelete: "restrict" }),
  bankAccountId: text("bank_account_id").references(() => bankAccounts.id, { onDelete: "set null" }),
  payoutMethod: text("payout_method").notNull(),
  amountCents: integer("amount_cents").notNull(),
  rocCents: integer("roc_cents").notNull().default(0),
  status: text("status").notNull().default("pending"),
  holdReason: text("hold_reason"),
  transactionId: text("transaction_id").references(() => transactions.id, { onDelete: "set null" }),
  rocTransactionId: text("roc_transaction_id").references(() => transactions.id, {
    onDelete: "set null",
  }),
  releasedAt: text("released_at"),
  createdAt: text("created_at").notNull(),
});

export const oauthMcpTokens = sqliteTable("oauth_mcp_tokens", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  tokenPrefix: text("token_prefix").notNull(),
  tokenHash: text("token_hash").notNull().unique(),
  scopesJson: text("scopes_json").notNull(),
  createdByUserId: text("created_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "restrict" }),
  expiresAt: text("expires_at").notNull(),
  lastUsedAt: text("last_used_at"),
  revokedAt: text("revoked_at"),
  createdAt: text("created_at").notNull(),
});

export const oauthMcpAuthCodes = sqliteTable("oauth_mcp_auth_codes", {
  id: text("id").primaryKey(),
  codeHash: text("code_hash").notNull().unique(),
  clientId: text("client_id").notNull(),
  clientName: text("client_name").notNull(),
  redirectUri: text("redirect_uri").notNull(),
  scopesJson: text("scopes_json").notNull(),
  codeChallenge: text("code_challenge").notNull(),
  codeChallengeMethod: text("code_challenge_method").notNull().default("S256"),
  createdByUserId: text("created_by_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "restrict" }),
  expiresAt: text("expires_at").notNull(),
  consumedAt: text("consumed_at"),
  createdAt: text("created_at").notNull(),
});

export const webhooks = sqliteTable("webhooks", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  targetUrl: text("target_url").notNull(),
  eventsJson: text("events_json").notNull(),
  signingSecretEnc: text("signing_secret_enc").notNull(),
  signingSecretKeyVersion: integer("signing_secret_key_version").notNull(),
  isActive: integer("is_active").notNull().default(1),
  createdByUserId: text("created_by_user_id").references(() => users.id, { onDelete: "set null" }),
  createdAt: text("created_at").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const webhookDeliveries = sqliteTable("webhook_deliveries", {
  id: text("id").primaryKey(),
  webhookId: text("webhook_id")
    .notNull()
    .references(() => webhooks.id, { onDelete: "cascade" }),
  eventType: text("event_type").notNull(),
  status: text("status").notNull(),
  httpStatus: integer("http_status"),
  errorMessage: text("error_message"),
  deliveredAt: text("delivered_at").notNull(),
});
