import { Hono } from "hono";
import { z } from "zod";
import {
  AUDIT_GENESIS_HASH,
  AUDIT_ROTATION_ACTION,
  KeyRing,
  computeDocumentMetaMac,
  encodeHex,
  encryptField,
  parseFieldKeyVersion,
  parseWrappedDekKeyVersion,
  reencryptField,
  rewrapDocumentDek,
  timingSafeEqualBytes,
  verifyAuditChain,
  verifyDocumentMetaMac,
  verifyKeyFingerprint,
  type SignedAuditChainEntry,
} from "@server/crypto";
import { classifyEmailError } from "@server/security/email-service";
import { runOffsiteD1Backup } from "@server/security/backup-service";
import { escapeHtmlText } from "@server/security/html-sanitize";
import { utf8Encode } from "@server/crypto/encoding";
import { primaryDb } from "@server/db/primary";
import { FIRM_SETTINGS_ROW_UUID } from "@server/db/schema";
import type { Env } from "@server/env";
import {
  appendAuditLog,
  getAuditSequencerState,
  triggerAuditAnchor,
} from "@server/security/audit-client";
import { sanitizeEmailHeaderText, sendDirectTransactionalEmail } from "@server/security/direct-email";
import { MAX_BANK_COOLING_OFF_HOURS, MIN_BANK_COOLING_OFF_HOURS } from "@server/security/bank-controls";
import { normalizeCanonicalDomain } from "@server/security/host-csrf";
import {
  findReferencedEncryptedVersions,
  invalidateKeyRingCache,
  resolveKeyRingState,
} from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import {
  isTurnstileTestKey,
  isVerifiedLocalhost,
  verifyTurnstileToken,
} from "@server/security/turnstile";

const updateSettingsSchema = z.object({
  firmName: z.string().trim().min(1).max(120).optional(),
  canonicalDomain: z.string().trim().min(1).max(253).optional(),
  senderEmail: z.string().email().max(254).nullable().optional(),
  senderName: z.string().trim().min(1).max(120).nullable().optional(),
  securityContactEmail: z.string().email().max(254).nullable().optional(),
  emailPreviewOffConfirmed: z.boolean().optional(),
  bankCoolingOffHours: z
    .number()
    .int()
    .min(MIN_BANK_COOLING_OFF_HOURS)
    .max(MAX_BANK_COOLING_OFF_HOURS)
    .optional(),
  inboundReplyDomain: z.string().trim().min(3).max(253).nullable().optional(),
  turnstileSiteKey: z.string().trim().min(1).max(200).nullable().optional(),
  turnstileSecretKey: z.string().trim().min(1).max(200).nullable().optional(),
  /** Fresh Turnstile token obtained from a preview widget using the NEW turnstileSiteKey (action: "settings_verify") — M4 */
  turnstileVerificationToken: z.string().trim().min(1).max(4096).optional(),
});

const registerRotationSchema = z.object({
  newMasterKeyConfirmation: z.string().min(1),
});

const SECURITY_TXT_TTL_MS = 180 * 24 * 60 * 60 * 1000; // 180 days (< 1 year per RFC 9116)
const AUDIT_VERIFY_PAGE_SIZE = 500;

interface AuditRow {
  seq: number;
  key_version: number;
  prev_hash: string;
  entry_hash: string;
  timestamp: string;
  actor_id: string | null;
  actor_role: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  metadata_json: string;
  rotation_prev_mac: string | null;
  rotation_prev_key_version: number | null;
}

function mapAuditRow(r: AuditRow): SignedAuditChainEntry {
  return {
    seq: r.seq,
    keyVersion: r.key_version,
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
    timestamp: r.timestamp,
    actorId: r.actor_id,
    actorRole: r.actor_role,
    action: r.action,
    targetType: r.target_type,
    targetId: r.target_id,
    metadataJson: r.metadata_json,
    rotationPrevMac: r.rotation_prev_mac,
    rotationPrevKeyVersion: r.rotation_prev_key_version,
  };
}

async function casReencryptUserTotp(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing,
  userId: string
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const row = await db
      .prepare("SELECT totp_secret_enc FROM users WHERE id = ?1")
      .bind(userId)
      .first<{ totp_secret_enc: string | null }>();
    if (!row?.totp_secret_enc) return false;
    if (parseFieldKeyVersion(row.totp_secret_enc) === ring.activeVersion) return false;

    const updated = await reencryptField(ring, {
      table: "users",
      column: "totp_secret",
      rowId: userId,
      ciphertext: row.totp_secret_enc,
    });
    const res = await db
      .prepare(
        `UPDATE users
         SET totp_secret_enc = ?1, totp_secret_key_version = ?2, updated_at = ?3
         WHERE id = ?4 AND totp_secret_enc = ?5`
      )
      .bind(updated, ring.activeVersion, new Date().toISOString(), userId, row.totp_secret_enc)
      .run();
    if ((res.meta?.changes ?? 0) === 1) {
      return true;
    }
  }
  throw new Error(`CAS conflict while re-encrypting users.totp_secret for ${userId}`);
}

async function casReencryptFirmTurnstile(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const row = await db
      .prepare("SELECT turnstile_secret_key_enc FROM firm_settings WHERE id = 'default'")
      .first<{ turnstile_secret_key_enc: string | null }>();
    if (!row?.turnstile_secret_key_enc) return false;
    if (parseFieldKeyVersion(row.turnstile_secret_key_enc) === ring.activeVersion) return false;

    const updated = await reencryptField(ring, {
      table: "firm_settings",
      column: "turnstile_secret_key",
      rowId: FIRM_SETTINGS_ROW_UUID,
      ciphertext: row.turnstile_secret_key_enc,
    });
    const res = await db
      .prepare(
        `UPDATE firm_settings
         SET turnstile_secret_key_enc = ?1, turnstile_secret_key_version = ?2, updated_at = ?3
         WHERE id = 'default' AND turnstile_secret_key_enc = ?4`
      )
      .bind(updated, ring.activeVersion, new Date().toISOString(), row.turnstile_secret_key_enc)
      .run();
    if ((res.meta?.changes ?? 0) === 1) {
      return true;
    }
  }
  throw new Error("CAS conflict while re-encrypting firm_settings.turnstile_secret_key");
}

const REENCRYPT_BATCH_LIMIT = 200;

async function casReencryptProfileTaxId(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing,
  profileId: string
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const row = await db
      .prepare("SELECT tax_id_enc, tax_id_key_version FROM investor_profiles WHERE id = ?1")
      .bind(profileId)
      .first<{ tax_id_enc: string | null; tax_id_key_version: number | null }>();
    if (!row?.tax_id_enc) return false;
    if (parseFieldKeyVersion(row.tax_id_enc) === ring.activeVersion) {
      // Repair stale tax_id_key_version column if ciphertext was already on activeVersion (Nit).
      if (row.tax_id_key_version !== ring.activeVersion) {
        await db
          .prepare(
            "UPDATE investor_profiles SET tax_id_key_version = ?1, updated_at = ?2 WHERE id = ?3 AND tax_id_enc = ?4"
          )
          .bind(ring.activeVersion, new Date().toISOString(), profileId, row.tax_id_enc)
          .run();
      }
      return false;
    }

    const updated = await reencryptField(ring, {
      table: "investor_profiles",
      column: "tax_id",
      rowId: profileId,
      ciphertext: row.tax_id_enc,
    });
    const res = await db
      .prepare(
        `UPDATE investor_profiles
         SET tax_id_enc = ?1, tax_id_key_version = ?2, updated_at = ?3
         WHERE id = ?4 AND tax_id_enc = ?5`
      )
      .bind(updated, ring.activeVersion, new Date().toISOString(), profileId, row.tax_id_enc)
      .run();
    if ((res.meta?.changes ?? 0) === 1) {
      return true;
    }
  }
  throw new Error(`CAS conflict while re-encrypting investor_profiles.tax_id for ${profileId}`);
}

async function casReencryptDocumentDekAndMac(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing,
  docId: string
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const row = await db
      .prepare(
        `SELECT id, profile_id, category, r2_key, wrapped_dek, dek_key_version, meta_mac, meta_mac_key_version
         FROM documents WHERE id = ?1`
      )
      .bind(docId)
      .first<{
        id: string;
        profile_id: string | null;
        category: string;
        r2_key: string;
        wrapped_dek: string;
        dek_key_version: number;
        meta_mac: string;
        meta_mac_key_version: number;
      }>();
    if (!row) return false;

    const macValid = await verifyDocumentMetaMac(ring, {
      docId: row.id,
      profileId: row.profile_id,
      category: row.category,
      r2Key: row.r2_key,
      wrappedDek: row.wrapped_dek,
      mac: row.meta_mac,
    });
    if (!macValid) {
      throw new Error(`Document metadata MAC verification failed before key rotation for doc ${docId}`);
    }

    const dekVersion = parseWrappedDekKeyVersion(row.wrapped_dek);
    const needsDek = dekVersion !== ring.activeVersion;
    const needsMac = row.meta_mac_key_version !== ring.activeVersion || needsDek;
    if (!needsDek && !needsMac) {
      if (row.dek_key_version !== ring.activeVersion) {
        await db
          .prepare("UPDATE documents SET dek_key_version = ?1, updated_at = ?2 WHERE id = ?3 AND wrapped_dek = ?4")
          .bind(ring.activeVersion, new Date().toISOString(), docId, row.wrapped_dek)
          .run();
      }
      return false;
    }

    // D1-only re-wrap & MAC recomputation: NEVER reads R2 ciphertext (Plan v5 §3A)!
    const nextWrappedDek = needsDek
      ? await rewrapDocumentDek(ring, { docId: row.id, wrappedDek: row.wrapped_dek })
      : row.wrapped_dek;
    const nextMetaMac = await computeDocumentMetaMac(ring, {
      docId: row.id,
      profileId: row.profile_id,
      category: row.category,
      r2Key: row.r2_key,
      wrappedDek: nextWrappedDek,
    });

    const res = await db
      .prepare(
        `UPDATE documents
         SET wrapped_dek = ?1, dek_key_version = ?2, meta_mac = ?3, meta_mac_key_version = ?4, updated_at = ?5
         WHERE id = ?6 AND wrapped_dek = ?7 AND meta_mac = ?8`
      )
      .bind(
        nextWrappedDek,
        ring.activeVersion,
        nextMetaMac,
        ring.activeVersion,
        new Date().toISOString(),
        row.id,
        row.wrapped_dek,
        row.meta_mac
      )
      .run();
    if ((res.meta?.changes ?? 0) === 1) {
      return true;
    }
  }
  throw new Error(`CAS conflict while re-wrapping document DEK/MAC for ${docId}`);
}

async function casReencryptBankAccount(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing,
  bankId: string
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const row = await db
      .prepare(
        "SELECT routing_number_enc, account_number_enc, bank_key_version FROM bank_accounts WHERE id = ?1"
      )
      .bind(bankId)
      .first<{ routing_number_enc: string; account_number_enc: string; bank_key_version: number }>();
    if (!row) return false;

    const rKv = parseFieldKeyVersion(row.routing_number_enc);
    const aKv = parseFieldKeyVersion(row.account_number_enc);
    if (rKv === ring.activeVersion && aKv === ring.activeVersion) {
      if (row.bank_key_version !== ring.activeVersion) {
        await db
          .prepare(
            "UPDATE bank_accounts SET bank_key_version = ?1, updated_at = ?2 WHERE id = ?3 AND routing_number_enc = ?4 AND account_number_enc = ?5"
          )
          .bind(
            ring.activeVersion,
            new Date().toISOString(),
            bankId,
            row.routing_number_enc,
            row.account_number_enc
          )
          .run();
      }
      return false;
    }

    const [nextRouting, nextAccount] = await Promise.all([
      rKv === ring.activeVersion
        ? Promise.resolve(row.routing_number_enc)
        : reencryptField(ring, {
            table: "bank_accounts",
            column: "routing_number",
            rowId: bankId,
            ciphertext: row.routing_number_enc,
          }),
      aKv === ring.activeVersion
        ? Promise.resolve(row.account_number_enc)
        : reencryptField(ring, {
            table: "bank_accounts",
            column: "account_number",
            rowId: bankId,
            ciphertext: row.account_number_enc,
          }),
    ]);

    const res = await db
      .prepare(
        `UPDATE bank_accounts
         SET routing_number_enc = ?1, account_number_enc = ?2, bank_key_version = ?3, updated_at = ?4
         WHERE id = ?5 AND routing_number_enc = ?6 AND account_number_enc = ?7`
      )
      .bind(
        nextRouting,
        nextAccount,
        ring.activeVersion,
        new Date().toISOString(),
        bankId,
        row.routing_number_enc,
        row.account_number_enc
      )
      .run();
    if ((res.meta?.changes ?? 0) === 1) {
      return true;
    }
  }
  throw new Error(`CAS conflict while re-encrypting bank account ${bankId}`);
}

async function casReencryptWebhookSecret(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing,
  webhookId: string
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const row = await db
      .prepare("SELECT signing_secret_enc, signing_secret_key_version FROM webhooks WHERE id = ?1")
      .bind(webhookId)
      .first<{ signing_secret_enc: string; signing_secret_key_version: number }>();
    if (!row) return false;
    if (parseFieldKeyVersion(row.signing_secret_enc) === ring.activeVersion) {
      if (row.signing_secret_key_version !== ring.activeVersion) {
        await db
          .prepare(
            "UPDATE webhooks SET signing_secret_key_version = ?1, updated_at = ?2 WHERE id = ?3 AND signing_secret_enc = ?4"
          )
          .bind(ring.activeVersion, new Date().toISOString(), webhookId, row.signing_secret_enc)
          .run();
      }
      return false;
    }
    const nextEnc = await reencryptField(ring, {
      table: "webhooks",
      column: "signing_secret",
      rowId: webhookId,
      ciphertext: row.signing_secret_enc,
    });
    const res = await db
      .prepare(
        `UPDATE webhooks
         SET signing_secret_enc = ?1, signing_secret_key_version = ?2, updated_at = ?3
         WHERE id = ?4 AND signing_secret_enc = ?5`
      )
      .bind(nextEnc, ring.activeVersion, new Date().toISOString(), webhookId, row.signing_secret_enc)
      .run();
    if ((res.meta?.changes ?? 0) === 1) {
      return true;
    }
  }
  throw new Error(`CAS conflict while re-encrypting webhook secret ${webhookId}`);
}

/**
 * Bounded per-invocation CAS re-encryption pass (M5):
 * Processes at most `REENCRYPT_BATCH_LIMIT` rows per HTTP call so large firms never hit D1's
 * 1,000-queries-per-invocation limit. Callers loop on `hasMore` until `readyToFinalize === true`.
 */
async function runIdempotentReencryptPass(
  db: D1DatabaseSession | D1Database,
  ring: KeyRing,
  batchLimit = REENCRYPT_BATCH_LIMIT
): Promise<{
  reencryptedCount: number;
  remainingOldVersions: number[];
  hasMore: boolean;
  integrityErrors: string[];
}> {
  let reencryptedCount = 0;
  const integrityErrors: string[] = [];
  let budget = Math.max(1, batchLimit);

  if (budget > 0 && (await casReencryptFirmTurnstile(db, ring))) {
    reencryptedCount += 1;
    budget -= 1;
  }

  if (budget > 0) {
    const { results: userRows } = await db
      .prepare(
        `SELECT id FROM users
         WHERE totp_secret_enc IS NOT NULL AND (totp_secret_key_version IS NULL OR totp_secret_key_version != ?1)
         LIMIT ?2`
      )
      .bind(ring.activeVersion, budget)
      .all<{ id: string }>();
    for (const u of userRows) {
      if (await casReencryptUserTotp(db, ring, u.id)) {
        reencryptedCount += 1;
      }
      budget -= 1;
      if (budget <= 0) break;
    }
  }

  if (budget > 0) {
    const { results: profileRows } = await db
      .prepare(
        `SELECT id FROM investor_profiles
         WHERE tax_id_enc IS NOT NULL AND (tax_id_key_version IS NULL OR tax_id_key_version != ?1)
         LIMIT ?2`
      )
      .bind(ring.activeVersion, budget)
      .all<{ id: string }>();
    for (const p of profileRows) {
      if (await casReencryptProfileTaxId(db, ring, p.id)) {
        reencryptedCount += 1;
      }
      budget -= 1;
      if (budget <= 0) break;
    }
  }

  if (budget > 0) {
    const { results: docRows } = await db
      .prepare(
        `SELECT id FROM documents
         WHERE dek_key_version != ?1 OR meta_mac_key_version != ?1
         LIMIT ?2`
      )
      .bind(ring.activeVersion, budget)
      .all<{ id: string }>();
    for (const d of docRows) {
      try {
        if (await casReencryptDocumentDekAndMac(db, ring, d.id)) {
          reencryptedCount += 1;
        }
      } catch (err) {
        // One corrupted document must not block rotating all remaining healthy records;
        // remainingOldVersions stays non-empty so finalize remains blocked until resolved.
        integrityErrors.push(err instanceof Error ? err.message : `Failed doc ${d.id}`);
      }
      budget -= 1;
      if (budget <= 0) break;
    }
  }

  if (budget > 0) {
    const { results: bankRows } = await db
      .prepare(
        `SELECT id FROM bank_accounts
         WHERE bank_key_version != ?1
         LIMIT ?2`
      )
      .bind(ring.activeVersion, budget)
      .all<{ id: string }>();
    for (const b of bankRows) {
      if (await casReencryptBankAccount(db, ring, b.id)) {
        reencryptedCount += 1;
      }
      budget -= 1;
      if (budget <= 0) break;
    }
  }

  if (budget > 0) {
    const { results: webhookRows } = await db
      .prepare(
        `SELECT id FROM webhooks
         WHERE signing_secret_key_version != ?1
         LIMIT ?2`
      )
      .bind(ring.activeVersion, budget)
      .all<{ id: string }>();
    for (const w of webhookRows) {
      if (await casReencryptWebhookSecret(db, ring, w.id)) {
        reencryptedCount += 1;
      }
      budget -= 1;
      if (budget <= 0) break;
    }
  }

  const referenced = await findReferencedEncryptedVersions(db);
  const remainingOldVersions = referenced.filter((v) => v !== ring.activeVersion);
  return {
    reencryptedCount,
    remainingOldVersions,
    hasMore: remainingOldVersions.length > 0,
    integrityErrors,
  };
}

interface SignedAnchorHeader {
  type: string;
  anchoredAt: string;
  fromSeq: number;
  toSeq: number;
  startingPrevHash: string;
  startingKeyVersion: number;
  headHash: string;
  headKeyVersion: number;
  entryCount: number;
  signatureKeyVersion: number;
  headerSignature: string;
}

async function verifySignedAnchorHeader(
  ring: KeyRing,
  rawHeader: SignedAnchorHeader
): Promise<boolean> {
  if (
    rawHeader.type !== "creinvestor_audit_anchor_v1" ||
    !ring.has(rawHeader.signatureKeyVersion) ||
    typeof rawHeader.headerSignature !== "string" ||
    !/^[0-9a-f]{64}$/.test(rawHeader.headerSignature)
  ) {
    return false;
  }
  const unsignedPayload = {
    type: rawHeader.type,
    anchoredAt: rawHeader.anchoredAt,
    fromSeq: rawHeader.fromSeq,
    toSeq: rawHeader.toSeq,
    startingPrevHash: rawHeader.startingPrevHash,
    startingKeyVersion: rawHeader.startingKeyVersion,
    headHash: rawHeader.headHash,
    headKeyVersion: rawHeader.headKeyVersion,
    entryCount: rawHeader.entryCount,
  };
  const key = ring.get(rawHeader.signatureKeyVersion).getAuditChainKey();
  const expectedBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    utf8Encode(JSON.stringify(unsignedPayload))
  );
  const expectedHex = encodeHex(new Uint8Array(expectedBuf));
  return timingSafeEqualBytes(utf8Encode(expectedHex), utf8Encode(rawHeader.headerSignature));
}

async function listAllAnchorKeys(bucket: R2Bucket): Promise<string[]> {
  const allKeys: string[] = [];
  let cursor: string | undefined;
  while (true) {
    const listed = await bucket.list({ prefix: "audit-anchors/", cursor });
    for (const obj of listed.objects) {
      allKeys.push(obj.key);
    }
    if (!listed.truncated) {
      break;
    }
    cursor = listed.cursor;
  }
  return allKeys.sort();
}

/**
 * Verifies replicated audit logs in pages up to `replicatedUpToSeq`:
 * - When seq 1's key is retired, paginates ALL R2 anchors with cursor, cryptographically verifies
 *   each anchor header's HMAC signature, picks the EARLIEST verified anchor whose key is still loaded,
 *   and ALWAYS verifies the D1 row at `anchor.toSeq` matches `anchor.headHash` & `anchor.headKeyVersion`
 *   before continuing page-by-page verification through `replicatedUpToSeq` (M5).
 */
async function verifyReplicatedAuditChainPaginated(options: {
  env: Env;
  ring: KeyRing;
  replicatedUpToSeq: number;
}): Promise<{
  valid: boolean;
  verifiedFromSeq: number;
  verifiedUpToSeq: number;
  reason?: string;
}> {
  if (options.replicatedUpToSeq === 0) {
    return { valid: true, verifiedFromSeq: 0, verifiedUpToSeq: 0 };
  }

  const db = primaryDb(options.env.DB);
  let cursorSeq = 1;
  let prevHash = AUDIT_GENESIS_HASH;
  let startingKeyVersion: number | undefined;

  const firstRow = await db
    .prepare("SELECT key_version FROM audit_logs WHERE seq = 1")
    .first<{ key_version: number }>();

  if (firstRow && !options.ring.has(firstRow.key_version)) {
    const keys = await listAllAnchorKeys(options.env.DOCS_BUCKET);
    let matchedAnchor: SignedAnchorHeader | null = null;

    // Scan ascending to pick the EARLIEST cryptographically verified anchor whose headKeyVersion is loaded (M5).
    for (const key of keys) {
      const obj = await options.env.DOCS_BUCKET.get(key);
      if (!obj) continue;
      const text = await obj.text();
      const firstLine = text.split("\n")[0];
      if (!firstLine) continue;
      let anchor: SignedAnchorHeader;
      try {
        anchor = JSON.parse(firstLine) as SignedAnchorHeader;
      } catch {
        continue;
      }
      if (
        !options.ring.has(anchor.headKeyVersion) ||
        anchor.toSeq > options.replicatedUpToSeq ||
        !(await verifySignedAnchorHeader(options.ring, anchor))
      ) {
        continue;
      }
      matchedAnchor = anchor;
      break;
    }

    if (!matchedAnchor) {
      return {
        valid: false,
        verifiedFromSeq: 0,
        verifiedUpToSeq: 0,
        reason: "No verified signed R2 audit anchor found for currently loaded key versions",
      };
    }

    // ALWAYS read and cryptographically verify D1 row at anchor.toSeq against the signed R2 anchor headHash (M5).
    const d1AnchorRow = await db
      .prepare(
        `SELECT seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version
         FROM audit_logs WHERE seq = ?1`
      )
      .bind(matchedAnchor.toSeq)
      .first<AuditRow>();

    if (
      !d1AnchorRow ||
      d1AnchorRow.key_version !== matchedAnchor.headKeyVersion ||
      !timingSafeEqualBytes(utf8Encode(d1AnchorRow.entry_hash), utf8Encode(matchedAnchor.headHash))
    ) {
      return {
        valid: false,
        verifiedFromSeq: matchedAnchor.toSeq,
        verifiedUpToSeq: matchedAnchor.toSeq - 1,
        reason: `D1 audit row at anchor seq ${matchedAnchor.toSeq} does not match signed R2 anchor headHash`,
      };
    }

    const anchorRowCheck = await verifyAuditChain(options.ring, [mapAuditRow(d1AnchorRow)], {
      startingSeq: d1AnchorRow.seq,
      startingPrevHash: d1AnchorRow.prev_hash,
      startingKeyVersion:
        d1AnchorRow.action === AUDIT_ROTATION_ACTION
          ? (d1AnchorRow.rotation_prev_key_version ?? d1AnchorRow.key_version)
          : d1AnchorRow.key_version,
      expectedFinalKeyVersion: d1AnchorRow.key_version,
    });
    if (!anchorRowCheck.valid) {
      return {
        valid: false,
        verifiedFromSeq: matchedAnchor.toSeq,
        verifiedUpToSeq: matchedAnchor.toSeq - 1,
        reason: `D1 audit row at anchor seq ${matchedAnchor.toSeq} failed MAC verification: ${anchorRowCheck.reason}`,
      };
    }

    if (matchedAnchor.toSeq === options.replicatedUpToSeq) {
      return {
        valid: true,
        verifiedFromSeq: matchedAnchor.toSeq,
        verifiedUpToSeq: matchedAnchor.toSeq,
      };
    }

    cursorSeq = matchedAnchor.toSeq + 1;
    prevHash = matchedAnchor.headHash;
    startingKeyVersion = matchedAnchor.headKeyVersion;
  }

  const verifiedFromSeq = cursorSeq;
  while (cursorSeq <= options.replicatedUpToSeq) {
    const endSeq = Math.min(options.replicatedUpToSeq, cursorSeq + AUDIT_VERIFY_PAGE_SIZE - 1);
    const { results } = await db
      .prepare(
        `SELECT seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version
         FROM audit_logs WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC`
      )
      .bind(cursorSeq, endSeq)
      .all<AuditRow>();

    if (results.length === 0) {
      return {
        valid: false,
        verifiedFromSeq,
        verifiedUpToSeq: cursorSeq - 1,
        reason: `Missing replicated audit entries starting at seq ${cursorSeq}`,
      };
    }

    const mapped = results.map(mapAuditRow);
    const isFinalPage = endSeq === options.replicatedUpToSeq;
    const lastOnPage = mapped[mapped.length - 1]!;

    const check = await verifyAuditChain(options.ring, mapped, {
      startingPrevHash: cursorSeq === 1 ? undefined : prevHash,
      startingSeq: cursorSeq,
      startingKeyVersion: cursorSeq === 1 ? undefined : startingKeyVersion,
      expectedFinalKeyVersion: isFinalPage ? options.ring.activeVersion : lastOnPage.keyVersion,
    });
    if (!check.valid) {
      return {
        valid: false,
        verifiedFromSeq,
        verifiedUpToSeq: check.failedSeq - 1,
        reason: check.reason,
      };
    }

    prevHash = lastOnPage.entryHash;
    startingKeyVersion = lastOnPage.keyVersion;
    cursorSeq = lastOnPage.seq + 1;
  }

  return {
    valid: true,
    verifiedFromSeq,
    verifiedUpToSeq: options.replicatedUpToSeq,
  };
}

export function createAdminSecurityRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get(
    "/audit-logs",
    enforceManifestPolicy("GET /api/admin/security/audit-logs"),
    async (c) => {
      const db = primaryDb(c.env.DB);
      const [seqState, keyState, latestRows] = await Promise.all([
        getAuditSequencerState(c.env),
        resolveKeyRingState(c.env),
        db
          .prepare(
            `SELECT seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version
             FROM audit_logs ORDER BY seq DESC LIMIT 100`
          )
          .all<AuditRow>(),
      ]);

      let chainVerification: {
        valid: boolean;
        verifiedFromSeq?: number;
        verifiedUpToSeq?: number;
        reason?: string;
      } = {
        valid: false,
        reason: "Key ring unavailable",
      };

      if (
        keyState.status === "ok" ||
        keyState.status === "rotation_unregistered" ||
        keyState.status === "rotation_pending" ||
        keyState.status === "rotation_in_progress"
      ) {
        chainVerification = await verifyReplicatedAuditChainPaginated({
          env: c.env,
          ring: keyState.ring,
          replicatedUpToSeq: seqState.replicatedUpToSeq,
        });
      }

      return c.json({
        sequencer: seqState,
        chainVerification,
        entries: latestRows.results.map(mapAuditRow),
      });
    }
  );

  router.patch(
    "/settings",
    enforceManifestPolicy("PATCH /api/admin/security/settings"),
    async (c) => {
      const principal = c.get("principal")!;
      const parsed = updateSettingsSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid security settings payload" }, 400);
      }

      const keyState = await resolveKeyRingState(c.env);
      if (
        keyState.status !== "ok" &&
        keyState.status !== "rotation_unregistered" &&
        keyState.status !== "rotation_pending" &&
        keyState.status !== "rotation_in_progress"
      ) {
        return c.json({ error: "Encryption key unavailable" }, 503);
      }

      // Validate canonicalDomain if updated (L1, L9).
      let normalizedDomain: string | undefined;
      if (parsed.data.canonicalDomain !== undefined) {
        const norm = normalizeCanonicalDomain(parsed.data.canonicalDomain, {
          allowLocalhost: isVerifiedLocalhost(c.req.raw, c.env),
        });
        if (!norm) {
          return c.json({ error: "Invalid canonical domain hostname" }, 400);
        }
        normalizedDomain = norm;
      }

      // Turnstile anti-lockout validation (M4):
      // Require siteKey + secretKey together, reject test keys outside localhost, AND verify a live
      // turnstileVerificationToken issued by the NEW siteKey against the NEW secret + target canonical domain!
      const hasSiteKey = parsed.data.turnstileSiteKey !== undefined;
      const hasSecretKey = parsed.data.turnstileSecretKey !== undefined;
      if (hasSiteKey !== hasSecretKey) {
        return c.json(
          {
            error:
              "turnstileSiteKey and turnstileSecretKey must be provided together (or both set to null to clear)",
          },
          400
        );
      }
      if (hasSiteKey && hasSecretKey) {
        const siteKey = parsed.data.turnstileSiteKey;
        const secretKey = parsed.data.turnstileSecretKey;
        if ((siteKey === null) !== (secretKey === null)) {
          return c.json(
            { error: "Both Turnstile keys must be non-null strings or both null" },
            400
          );
        }
        if (
          siteKey !== null &&
          siteKey !== undefined &&
          secretKey !== null &&
          secretKey !== undefined
        ) {
          const localDev = isVerifiedLocalhost(c.req.raw, c.env);
          if (!localDev && (isTurnstileTestKey(siteKey) || isTurnstileTestKey(secretKey))) {
            return c.json(
              { error: "Turnstile test keys (1x/2x/3x) cannot be saved outside localhost dev" },
              400
            );
          }
          if (!localDev) {
            const currentFirm = await primaryDb(c.env.DB)
              .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
              .first<{ canonical_domain: string | null }>();
            const targetHostname = normalizedDomain ?? currentFirm?.canonical_domain ?? null;

            const liveCheck = await verifyTurnstileToken({
              request: c.req.raw,
              env: c.env,
              config: { siteKey, secretKey, source: "firm_settings" },
              token: parsed.data.turnstileVerificationToken,
              expectedHostname: targetHostname,
              expectedAction: "settings_verify",
            });
            if (!liveCheck.ok) {
              return c.json(
                {
                  error: `New Turnstile widget verification failed (${liveCheck.reason}); complete a test challenge with the new site key before saving`,
                },
                400
              );
            }
          }
        }
      }

      // Validate inboundReplyDomain if updated (must be a valid hostname distinct from outbound sender domain to avoid MX conflict 2008).
      let normalizedInboundDomain: string | null | undefined;
      if (parsed.data.inboundReplyDomain !== undefined) {
        if (parsed.data.inboundReplyDomain === null) {
          normalizedInboundDomain = null;
        } else {
          const normInbound = normalizeCanonicalDomain(parsed.data.inboundReplyDomain, {
            allowLocalhost: false,
          });
          if (!normInbound) {
            return c.json({ error: "Invalid inboundReplyDomain hostname" }, 400);
          }
          const currentFirm = await primaryDb(c.env.DB)
            .prepare("SELECT sender_email FROM firm_settings WHERE id = 'default'")
            .first<{ sender_email: string | null }>();
          const effectiveSender = parsed.data.senderEmail ?? currentFirm?.sender_email ?? null;
          const senderDomain = effectiveSender?.split("@")[1]?.toLowerCase() ?? null;
          if (senderDomain && normInbound === senderDomain) {
            return c.json(
              {
                error:
                  "inboundReplyDomain must be a separate subdomain from your outbound sender_email domain (e.g. reply.yourdomain.com) to avoid Cloudflare MX conflicts",
              },
              400
            );
          }
          normalizedInboundDomain = normInbound;
        }
      }

      const updatedFields: string[] = [];
      if (parsed.data.firmName !== undefined) updatedFields.push("firmName");
      if (normalizedDomain !== undefined) updatedFields.push("canonicalDomain");
      if (parsed.data.senderEmail !== undefined) updatedFields.push("senderEmail");
      if (parsed.data.senderName !== undefined) updatedFields.push("senderName");
      if (parsed.data.securityContactEmail !== undefined) updatedFields.push("securityContactEmail");
      if (parsed.data.emailPreviewOffConfirmed !== undefined) {
        updatedFields.push("emailPreviewOffConfirmed");
      }
      if (parsed.data.bankCoolingOffHours !== undefined) updatedFields.push("bankCoolingOffHours");
      if (normalizedInboundDomain !== undefined) updatedFields.push("inboundReplyDomain");
      if (hasSiteKey) updatedFields.push("turnstile");

      // Record audit entry BEFORE mutating D1 so failed audit aborts cleanly (M8).
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "settings.security_updated",
        targetType: "firm_settings",
        targetId: "default",
        metadata: { fields: updatedFields },
      });

      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();
      const statements: D1PreparedStatement[] = [];

      if (parsed.data.firmName !== undefined) {
        statements.push(
          db
            .prepare("UPDATE firm_settings SET firm_name = ?1, updated_at = ?2 WHERE id = 'default'")
            .bind(sanitizeEmailHeaderText(parsed.data.firmName), nowIso)
        );
      }
      if (normalizedDomain !== undefined) {
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET canonical_domain = ?1, updated_at = ?2 WHERE id = 'default'"
            )
            .bind(normalizedDomain, nowIso)
        );
      }
      if (parsed.data.senderEmail !== undefined) {
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET sender_email = ?1, updated_at = ?2 WHERE id = 'default'"
            )
            .bind(parsed.data.senderEmail?.toLowerCase() ?? null, nowIso)
        );
      }
      if (parsed.data.senderName !== undefined) {
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET sender_name = ?1, updated_at = ?2 WHERE id = 'default'"
            )
            .bind(
              parsed.data.senderName ? sanitizeEmailHeaderText(parsed.data.senderName) : null,
              nowIso
            )
        );
      }
      if (parsed.data.securityContactEmail !== undefined) {
        const expiresIso = parsed.data.securityContactEmail
          ? new Date(Date.now() + SECURITY_TXT_TTL_MS).toISOString()
          : null;
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET security_contact_email = ?1, security_txt_expires_at = ?2, updated_at = ?3 WHERE id = 'default'"
            )
            .bind(parsed.data.securityContactEmail?.toLowerCase() ?? null, expiresIso, nowIso)
        );
      }
      if (parsed.data.emailPreviewOffConfirmed !== undefined) {
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET email_preview_off_confirmed = ?1, updated_at = ?2 WHERE id = 'default'"
            )
            .bind(parsed.data.emailPreviewOffConfirmed ? 1 : 0, nowIso)
        );
      }
      if (parsed.data.bankCoolingOffHours !== undefined) {
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET bank_cooling_off_hours = ?1, updated_at = ?2 WHERE id = 'default'"
            )
            .bind(parsed.data.bankCoolingOffHours, nowIso)
        );
      }
      if (normalizedInboundDomain !== undefined) {
        statements.push(
          db
            .prepare(
              "UPDATE firm_settings SET inbound_reply_domain = ?1, updated_at = ?2 WHERE id = 'default'"
            )
            .bind(normalizedInboundDomain, nowIso)
        );
      }
      if (hasSiteKey && hasSecretKey) {
        const siteKey = parsed.data.turnstileSiteKey ?? null;
        const secretKey = parsed.data.turnstileSecretKey ?? null;
        const secretEnc =
          secretKey !== null
            ? await encryptField(keyState.ring, {
                table: "firm_settings",
                column: "turnstile_secret_key",
                rowId: FIRM_SETTINGS_ROW_UUID,
                plaintext: secretKey,
              })
            : null;
        const secretKv = secretEnc !== null ? keyState.ring.activeVersion : null;
        statements.push(
          db
            .prepare(
              `UPDATE firm_settings
               SET turnstile_site_key = ?1, turnstile_secret_key_enc = ?2, turnstile_secret_key_version = ?3, updated_at = ?4
               WHERE id = 'default'`
            )
            .bind(siteKey, secretEnc, secretKv, nowIso)
        );
      }

      if (statements.length > 0) {
        await db.batch(statements);
      }
      invalidateKeyRingCache();

      return c.json({ ok: true, updatedFields });
    }
  );

  // Rotation Step 1: Register & confirm offline Recovery Kit for candidate key in ENCRYPTION_MASTER_KEY
  router.post(
    "/key-rotation/register",
    enforceManifestPolicy("POST /api/admin/security/key-rotation/register"),
    async (c) => {
      const principal = c.get("principal")!;
      const parsed = registerRotationSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid key rotation registration payload" }, 400);
      }

      const keyState = await resolveKeyRingState(c.env, { bypassCache: true });
      if (keyState.status !== "rotation_unregistered") {
        return c.json(
          { error: `Cannot register pending key in current key state (${keyState.status})` },
          409
        );
      }

      const matches = await verifyKeyFingerprint(
        parsed.data.newMasterKeyConfirmation,
        keyState.candidateFingerprint
      );
      if (!matches) {
        return c.json(
          {
            error:
              "Re-entered Recovery Kit key does not match the candidate ENCRYPTION_MASTER_KEY",
          },
          400
        );
      }

      const db = primaryDb(c.env.DB);
      const existingPending = await db
        .prepare("SELECT version FROM key_versions WHERE status = 'pending'")
        .first<{ version: number }>();
      if (existingPending) {
        return c.json(
          {
            error: `A stale pending key v${existingPending.version} already exists; cancel it via /key-rotation/cancel first`,
          },
          409
        );
      }

      const maxRow = await db
        .prepare("SELECT MAX(version) AS max_ver FROM key_versions")
        .first<{ max_ver: number | null }>();
      const nextVersion = (maxRow?.max_ver ?? keyState.ring.activeVersion) + 1;

      // Audit intent before D1 insert (M8).
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "key.rotation_registered",
        targetType: "key_version",
        targetId: `v${nextVersion}`,
        metadata: {
          activeVersion: keyState.ring.activeVersion,
          pendingVersion: nextVersion,
        },
      });

      const nowIso = new Date().toISOString();
      await db
        .prepare(
          `INSERT INTO key_versions (version, fingerprint, status, recovery_confirmed_at, created_at)
           VALUES (?1, ?2, 'pending', ?3, ?3)`
        )
        .bind(nextVersion, keyState.candidateFingerprint, nowIso)
        .run();

      invalidateKeyRingCache();

      return c.json({
        ok: true,
        pendingVersion: nextVersion,
        fingerprintPrefix: keyState.candidateFingerprint.slice(0, 12),
      });
    }
  );

  // Rotation Cancel: clean up a stale pending version (L7)
  router.post(
    "/key-rotation/cancel",
    enforceManifestPolicy("POST /api/admin/security/key-rotation/cancel"),
    async (c) => {
      const principal = c.get("principal")!;
      const db = primaryDb(c.env.DB);
      const pending = await db
        .prepare("SELECT version FROM key_versions WHERE status = 'pending'")
        .first<{ version: number }>();
      if (!pending) {
        return c.json({ error: "No pending key rotation to cancel" }, 404);
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "key.rotation_cancelled",
        targetType: "key_version",
        targetId: `v${pending.version}`,
        metadata: { cancelledVersion: pending.version },
      });

      await db
        .prepare("DELETE FROM key_versions WHERE version = ?1 AND status = 'pending'")
        .bind(pending.version)
        .run();

      invalidateKeyRingCache();
      return c.json({ ok: true, cancelledVersion: pending.version });
    }
  );

  // Rotation Step 2: Atomic db.batch switch (old -> draining, new -> active), dual-MAC audit checkpoint, initial CAS re-encrypt pass (H2)
  router.post(
    "/key-rotation/activate",
    enforceManifestPolicy("POST /api/admin/security/key-rotation/activate"),
    async (c) => {
      const principal = c.get("principal")!;
      const keyState = await resolveKeyRingState(c.env, { bypassCache: true });
      if (keyState.status !== "rotation_pending") {
        return c.json(
          { error: `Cannot activate rotation in current key state (${keyState.status})` },
          409
        );
      }
      if (!c.env.ENCRYPTION_MASTER_KEY || !c.env.ENCRYPTION_MASTER_KEY_PREVIOUS) {
        return c.json(
          { error: "Both ENCRYPTION_MASTER_KEY and ENCRYPTION_MASTER_KEY_PREVIOUS are required" },
          503
        );
      }

      const oldVersion = keyState.ring.activeVersion;
      const newVersion = keyState.pendingVersion;
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      // Single atomic db.batch transitions old -> 'draining' (NOT retired yet!) and new -> 'active' (H2).
      const batchRes = await db.batch([
        db
          .prepare(
            "UPDATE key_versions SET status = 'draining' WHERE version = ?1 AND status = 'active'"
          )
          .bind(oldVersion),
        db
          .prepare(
            `UPDATE key_versions
             SET status = 'active', activated_at = ?1
             WHERE version = ?2 AND status = 'pending' AND recovery_confirmed_at IS NOT NULL
               AND EXISTS (SELECT 1 FROM key_versions WHERE version = ?3 AND status = 'draining')`
          )
          .bind(nowIso, newVersion, oldVersion),
      ]);

      if ((batchRes[0]?.meta?.changes ?? 0) !== 1 || (batchRes[1]?.meta?.changes ?? 0) !== 1) {
        return c.json({ error: "Key rotation state changed concurrently" }, 409);
      }

      invalidateKeyRingCache();

      // Write dual-MAC key.rotate audit checkpoint (also auto-protected inside AuditSequencer mutex).
      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: AUDIT_ROTATION_ACTION,
        targetType: "key_version",
        targetId: `v${newVersion}`,
        metadata: { fromVersion: oldVersion, toVersion: newVersion },
        rotationOldVersion: oldVersion,
      });

      const dualRing = await KeyRing.create({
        activeVersion: newVersion,
        entries: [
          { version: oldVersion, keyBase64: c.env.ENCRYPTION_MASTER_KEY_PREVIOUS },
          {
            version: newVersion,
            keyBase64: c.env.ENCRYPTION_MASTER_KEY,
            expectedFingerprint: keyState.pendingFingerprint,
          },
        ],
      });

      const { reencryptedCount, remainingOldVersions, hasMore, integrityErrors } =
        await runIdempotentReencryptPass(db, dualRing);
      const anchor = await triggerAuditAnchor(c.env);

      return c.json({
        ok: true,
        drainingVersion: oldVersion,
        activeVersion: newVersion,
        reencryptedCount,
        remainingOldVersions,
        hasMore,
        integrityErrors,
        readyToFinalize: !hasMore && integrityErrors.length === 0,
        auditAnchorKey: anchor.r2Key ?? null,
      });
    }
  );

  // Rotation Step 2b: Idempotent resumable CAS re-encryption pass during rotation_in_progress (H2, M5)
  router.post(
    "/key-rotation/reencrypt",
    enforceManifestPolicy("POST /api/admin/security/key-rotation/reencrypt"),
    async (c) => {
      const keyState = await resolveKeyRingState(c.env, { bypassCache: true });
      if (keyState.status !== "rotation_in_progress") {
        return c.json(
          { error: `Re-encryption requires rotation_in_progress state (got ${keyState.status})` },
          409
        );
      }
      const db = primaryDb(c.env.DB);
      const { reencryptedCount, remainingOldVersions, hasMore, integrityErrors } =
        await runIdempotentReencryptPass(db, keyState.ring);
      return c.json({
        ok: true,
        activeVersion: keyState.ring.activeVersion,
        drainingVersion: keyState.drainingVersion,
        reencryptedCount,
        remainingOldVersions,
        hasMore,
        integrityErrors,
        readyToFinalize: !hasMore && integrityErrors.length === 0,
      });
    }
  );

  // Rotation Step 3: Verify ZERO rows still reference draining version, anchor audit log, then retire (H2)
  router.post(
    "/key-rotation/finalize",
    enforceManifestPolicy("POST /api/admin/security/key-rotation/finalize"),
    async (c) => {
      const principal = c.get("principal")!;
      const keyState = await resolveKeyRingState(c.env, { bypassCache: true });
      if (keyState.status !== "rotation_in_progress") {
        return c.json(
          { error: `Finalize requires rotation_in_progress state (got ${keyState.status})` },
          409
        );
      }

      const db = primaryDb(c.env.DB);
      const referenced = await findReferencedEncryptedVersions(db);
      const remainingOld = referenced.filter((v) => v !== keyState.ring.activeVersion);
      if (remainingOld.length > 0) {
        return c.json(
          {
            error: `Cannot retire v${keyState.drainingVersion}: encrypted rows still reference ${remainingOld
              .map((v) => `v${v}`)
              .join(", ")}. Run /key-rotation/reencrypt first.`,
            remainingOldVersions: remainingOld,
          },
          409
        );
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "key.rotation_finalized",
        targetType: "key_version",
        targetId: `v${keyState.drainingVersion}`,
        metadata: {
          retiredVersion: keyState.drainingVersion,
          activeVersion: keyState.ring.activeVersion,
        },
      });

      const anchor = await triggerAuditAnchor(c.env);

      await db
        .prepare(
          "UPDATE key_versions SET status = 'retired', retired_at = ?1 WHERE version = ?2 AND status = 'draining'"
        )
        .bind(new Date().toISOString(), keyState.drainingVersion)
        .run();

      invalidateKeyRingCache();

      return c.json({
        ok: true,
        retiredVersion: keyState.drainingVersion,
        activeVersion: keyState.ring.activeVersion,
        auditAnchorKey: anchor.r2Key ?? null,
        nextStep:
          "You may now safely remove ENCRYPTION_MASTER_KEY_PREVIOUS (`npx wrangler secret delete ENCRYPTION_MASTER_KEY_PREVIOUS`).",
      });
    }
  );

  // Send Test Email via Cloudflare Email Service + update degraded-mode state (Plan v5 Commit 5)
  router.post(
    "/email/test",
    enforceManifestPolicy("POST /api/admin/security/email/test"),
    async (c) => {
      const principal = c.get("principal")!;
      const body = (await c.req.json().catch(() => ({}))) as { toEmail?: unknown };
      const targetEmail =
        typeof body.toEmail === "string" && z.string().email().safeParse(body.toEmail.trim()).success
          ? body.toEmail.trim().toLowerCase()
          : principal.email;

      const db = primaryDb(c.env.DB);
      const firm = await db
        .prepare(
          "SELECT firm_name, sender_email, sender_name, email_preview_off_confirmed FROM firm_settings WHERE id = 'default'"
        )
        .first<{
          firm_name: string | null;
          sender_email: string | null;
          sender_name: string | null;
          email_preview_off_confirmed: number;
        }>();

      if (!firm?.sender_email) {
        return c.json(
          { error: "Configure a verified sender email in Firm Settings before sending a test email" },
          400
        );
      }

      const nowIso = new Date().toISOString();
      const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
      try {
        await c.env.EMAIL.send({
          from: {
            email: sanitizeEmailHeaderText(firm.sender_email),
            name: sanitizeEmailHeaderText(firm.sender_name ?? firmName),
          },
          to: sanitizeEmailHeaderText(targetEmail),
          subject: `${firmName}: Cloudflare Email Service test`,
          text: `This is a test email from ${firmName} confirming Cloudflare Email Service sending is operational.\n\nSecurity reminder: Confirm Email Preview is turned OFF in your Cloudflare dashboard so investor emails are not retained in dashboard logs.`,
          html: `<p>This is a test email from <strong>${escapeHtmlText(
            firmName
          )}</strong> confirming Cloudflare Email Service sending is operational.</p><p><strong>Security reminder:</strong> Turn <strong>Email Preview OFF</strong> in Cloudflare Dashboard &rarr; Email Service.</p>`,
        });

        await db
          .prepare(
            "UPDATE firm_settings SET email_sender_degraded_at = NULL, email_sender_degraded_reason = NULL, updated_at = ?1 WHERE id = 'default'"
          )
          .bind(nowIso)
          .run();

        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "email.test_sent",
          targetType: "firm_settings",
          targetId: "default",
          metadata: { ok: true },
        });

        return c.json({
          ok: true,
          sentTo: targetEmail,
          emailPreviewOffConfirmed: firm.email_preview_off_confirmed === 1,
          warning:
            firm.email_preview_off_confirmed === 1
              ? null
              : "Reminder: Turn OFF Cloudflare Email Service 'Email Preview' in your Cloudflare dashboard to avoid 7-day dashboard retention of investor emails.",
        });
      } catch (err) {
        const { code, redactedMessage } = classifyEmailError(err);
        if (code === "E_SENDER_DOMAIN_NOT_AVAILABLE") {
          await db
            .prepare(
              "UPDATE firm_settings SET email_sender_degraded_at = ?1, email_sender_degraded_reason = ?2, updated_at = ?1 WHERE id = 'default'"
            )
            .bind(nowIso, redactedMessage)
            .run();
        }
        await appendAuditLog(c.env, {
          actorId: principal.userId,
          actorRole: principal.role,
          action: "email.test_failed",
          targetType: "firm_settings",
          targetId: "default",
          metadata: { errorCode: code },
        });
        return c.json({ ok: false, error: redactedMessage, code }, 503);
      }
    }
  );

  // Off-site D1 JSONL R2 backup run history (Plan v5 Commit 6)
  router.get(
    "/backups",
    enforceManifestPolicy("GET /api/admin/security/backups"),
    async (c) => {
      const db = primaryDb(c.env.DB);
      const { results } = await db
        .prepare(
          `SELECT id, trigger_type, status, r2_prefix, manifest_key, table_count,
                  total_rows, total_bytes, error_message, started_at, completed_at
           FROM backup_runs
           ORDER BY started_at DESC
           LIMIT 50`
        )
        .all();
      return c.json({
        backups: results,
        pointInTimeRestoreNote:
          "Use Cloudflare D1 Time Travel for consistent point-in-time transactional restore; R2 JSONL exports are off-site compliance copies.",
      });
    }
  );

  // Trigger an on-demand off-site D1 JSONL R2 backup (step_up_sponsor_admin)
  router.post(
    "/backups/run",
    enforceManifestPolicy("POST /api/admin/security/backups/run"),
    async (c) => {
      const principal = c.get("principal")!;
      try {
        const summary = await runOffsiteD1Backup(c.env, "manual", {
          id: principal.userId,
          role: principal.role,
        });
        return c.json({ ok: true, backup: summary }, 201);
      } catch (err) {
        return c.json(
          { error: err instanceof Error ? err.message : "Off-site backup run failed" },
          500
        );
      }
    }
  );

  // Audited sponsor-assisted email change for locked-out investors (Plan v5 §3E & Commit 7)
  const adminEmailChangeSchema = z.object({
    newEmail: z.string().trim().email().max(254),
    reason: z.string().trim().min(5).max(500),
  });

  router.post(
    "/users/:id/email-change",
    enforceManifestPolicy("POST /api/admin/security/users/:id/email-change"),
    async (c) => {
      const principal = c.get("principal")!;
      const targetUserId = c.req.param("id");
      const parsed = adminEmailChangeSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Valid newEmail and audit reason (5..500 chars) are required" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const target = await db
        .prepare("SELECT id, email, full_name, role FROM users WHERE id = ?1")
        .bind(targetUserId)
        .first<{ id: string; email: string; full_name: string; role: string }>();
      if (!target) {
        return c.json({ error: "User not found" }, 404);
      }

      // M4: Sponsor-assisted email change is strictly scoped to locked-out investors (never self or other sponsors/admins!)
      if (target.id === principal.userId || target.role !== "investor") {
        return c.json(
          {
            error:
              "Sponsor-assisted email changes are restricted to investor accounts; sponsor accounts must use dual-confirmed self-service email change",
          },
          403
        );
      }

      const newEmail = parsed.data.newEmail.toLowerCase();
      const oldEmail = target.email.toLowerCase();
      if (newEmail === oldEmail) {
        return c.json({ error: "New email matches existing email" }, 400);
      }

      const nowIso = new Date().toISOString();
      try {
        // M3 + Dual-Control Recovery Ledger: Atomically update email, append recovering admin to permanent
        // `user_admin_recoveries` ledger (never overwrites prior recovering admins!), clear pending
        // email_change_requests & unused auth_tokens, and revoke active sessions!
        await db.batch([
          db
            .prepare("UPDATE users SET email = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(newEmail, nowIso, target.id),
          db
            .prepare(
              `INSERT INTO user_admin_recoveries (id, user_id, recovered_by_user_id, action, created_at)
               VALUES (?1, ?2, ?3, 'email_change', ?4)`
            )
            .bind(crypto.randomUUID(), target.id, principal.userId, nowIso),
          db
            .prepare("UPDATE contacts SET email = ?1, updated_at = ?2 WHERE user_id = ?3")
            .bind(newEmail, nowIso, target.id),
          db
            .prepare("DELETE FROM email_change_requests WHERE user_id = ?1 AND completed_at IS NULL")
            .bind(target.id),
          db
            .prepare("DELETE FROM auth_tokens WHERE user_id = ?1 AND used_at IS NULL")
            .bind(target.id),
          db
            .prepare(
              `UPDATE investor_invites
               SET revoked_at = ?1
               WHERE contact_id IN (SELECT id FROM contacts WHERE user_id = ?2)
                 AND accepted_at IS NULL AND revoked_at IS NULL`
            )
            .bind(nowIso, target.id),
          db
            .prepare("UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL")
            .bind(nowIso, target.id),
        ]);
      } catch (err) {
        if (err instanceof Error && err.message.includes("UNIQUE constraint failed")) {
          return c.json({ error: "That email address is already assigned to another user" }, 409);
        }
        throw err;
      }

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "admin.user_email_changed",
        targetType: "user",
        targetId: target.id,
        metadata: { reason: parsed.data.reason, targetRole: target.role },
      });

      const [firm, { results: admins }] = await Promise.all([
        db
          .prepare("SELECT firm_name, sender_email, sender_name FROM firm_settings WHERE id = 'default'")
          .first<{ firm_name: string | null; sender_email: string | null; sender_name: string | null }>(),
        db
          .prepare("SELECT email FROM users WHERE role = 'sponsor_admin' AND is_active = 1")
          .all<{ email: string }>(),
      ]);
      if (firm?.sender_email) {
        const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
        const alertSubject = `${firmName}: Security alert — Account email updated by administrator`;
        const alertText = `An administrator (${principal.email}) updated the email address on investor account ${oldEmail} -> ${newEmail} and revoked all active sessions.\n\nIf you did not authorize this change, contact your sponsor administrator immediately.`;
        const alertHtml = `<p>An administrator (${escapeHtmlText(
          principal.email
        )}) updated the email address on investor account <strong>${escapeHtmlText(
          oldEmail
        )}</strong> &rarr; <strong>${escapeHtmlText(
          newEmail
        )}</strong> and signed out all active sessions.</p><p>If you did not authorize this change, contact your sponsor administrator immediately.</p>`;

        const recipients = new Set<string>([oldEmail, newEmail]);
        for (const a of admins) {
          if (a.email) recipients.add(a.email.toLowerCase());
        }
        await Promise.all(
          Array.from(recipients).map((toEmail) =>
            sendDirectTransactionalEmail(c.env, {
              fromEmail: firm.sender_email,
              fromName: firm.sender_name ?? firmName,
              toEmail,
              subject: alertSubject,
              text: alertText,
              html: alertHtml,
            }).catch(() => {})
          )
        );
      }

      return c.json({ ok: true, userId: target.id, newEmail });
    }
  );

  // M6: Audited sponsor-assisted passkey recovery for locked-out investors who lost their passkey device!
  const adminResetPasskeysSchema = z.object({
    reason: z.string().trim().min(5).max(500),
  });

  router.post(
    "/users/:id/reset-passkeys",
    enforceManifestPolicy("POST /api/admin/security/users/:id/reset-passkeys"),
    async (c) => {
      const principal = c.get("principal")!;
      const targetUserId = c.req.param("id");
      const parsed = adminResetPasskeysSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Audit reason (5..500 chars) is required" }, 400);
      }

      const db = primaryDb(c.env.DB);
      const target = await db
        .prepare("SELECT id, email, role FROM users WHERE id = ?1")
        .bind(targetUserId)
        .first<{ id: string; email: string; role: string }>();
      if (!target) return c.json({ error: "User not found" }, 404);
      if (target.id === principal.userId || target.role !== "investor") {
        return c.json(
          { error: "Sponsor-assisted passkey reset is restricted to investor accounts" },
          403
        );
      }

      const nowIso = new Date().toISOString();
      await db.batch([
        db.prepare("DELETE FROM passkeys WHERE user_id = ?1").bind(target.id),
        db.prepare("DELETE FROM webauthn_challenges WHERE user_id = ?1").bind(target.id),
        db
          .prepare("UPDATE users SET passkey_count = 0, updated_at = ?1 WHERE id = ?2")
          .bind(nowIso, target.id),
        db
          .prepare(
            `INSERT INTO user_admin_recoveries (id, user_id, recovered_by_user_id, action, created_at)
             VALUES (?1, ?2, ?3, 'passkey_reset', ?4)`
          )
          .bind(crypto.randomUUID(), target.id, principal.userId, nowIso),
        db
          .prepare("UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL")
          .bind(nowIso, target.id),
      ]);

      await appendAuditLog(c.env, {
        actorId: principal.userId,
        actorRole: principal.role,
        action: "admin.user_passkeys_reset",
        targetType: "user",
        targetId: target.id,
        metadata: { reason: parsed.data.reason },
      });

      const [firm, { results: admins }] = await Promise.all([
        db
          .prepare("SELECT firm_name, sender_email, sender_name FROM firm_settings WHERE id = 'default'")
          .first<{ firm_name: string | null; sender_email: string | null; sender_name: string | null }>(),
        db
          .prepare("SELECT email FROM users WHERE role = 'sponsor_admin' AND is_active = 1")
          .all<{ email: string }>(),
      ]);
      if (firm?.sender_email) {
        const firmName = sanitizeEmailHeaderText(firm.firm_name ?? "CREInvestor");
        const recipients = new Set<string>([target.email.toLowerCase()]);
        for (const a of admins) {
          if (a.email) recipients.add(a.email.toLowerCase());
        }
        await Promise.all(
          Array.from(recipients).map((toEmail) =>
            sendDirectTransactionalEmail(c.env, {
              fromEmail: firm.sender_email,
              fromName: firm.sender_name ?? firmName,
              toEmail,
              subject: `${firmName}: Security alert — Passkeys reset by administrator`,
              text: `An administrator (${principal.email}) removed registered passkeys on investor account ${target.email} and revoked active sessions so they can re-enroll a new device.\n\nIf you did not authorize this recovery, contact your administrator immediately.`,
              html: `<p>An administrator (${escapeHtmlText(
                principal.email
              )}) removed registered passkeys on investor account <strong>${escapeHtmlText(
                target.email
              )}</strong> and revoked active sessions.</p><p>If you did not authorize this recovery, contact your administrator immediately.</p>`,
            }).catch(() => {})
          )
        );
      }

      return c.json({ ok: true, userId: target.id });
    }
  );

  return router;
}
