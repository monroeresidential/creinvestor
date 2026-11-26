import { encodeHex } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";

/**
 * Explicit allowlist of durable D1 tables exported to locked R2 off-site JSONL copies.
 * Ephemeral auth/session tables (`sessions`, `auth_tokens`, `email_unsubscribe_tokens`, `backup_runs`)
 * are intentionally excluded. All encrypted PII (`tax_id_enc`, `totp_secret_enc`, `turnstile_secret_key_enc`)
 * and `wrapped_dek` columns remain ciphertext-only in R2 backups.
 */
export const BACKUP_EXPORT_TABLES = [
  "system_meta",
  "firm_settings",
  "key_versions",
  "users",
  "recovery_codes",
  "contacts",
  "investor_profiles",
  "profile_shares",
  "accreditations",
  "tags",
  "contact_tags",
  "pipelines",
  "pipeline_stages",
  "pipeline_entries",
  "tasks",
  "activities",
  "offerings",
  "offering_classes",
  "holdings",
  "transactions",
  "documents",
  "investor_updates",
  "update_attachments",
  "email_deliveries",
  "email_unsubscribes",
  "investor_invites",
  "tax_expectations",
  "tax_document_requests",
  "bank_accounts",
  "passkeys",
  "user_admin_recoveries",
  "deal_rooms",
  "deal_room_tabs",
  "deal_room_gallery",
  "deal_room_documents",
  "deal_room_access",
  "soft_commitments",
  "offering_views",
  "offering_survey_responses",
  "waterfall_models",
  "waterfall_runs",
  "waterfall_allocations",
  "capital_calls",
  "capital_call_items",
  "distribution_batches",
  "distribution_batch_items",
  "webhooks",
  "webhook_deliveries",
  "audit_logs",
] as const;

const PAGE_SIZE = 500;
const MAX_PART_BYTES = 1024 * 1024; // ~1 MiB per R2 JSONL part to keep Worker memory flat

export interface BackupPartManifest {
  key: string;
  rowCount: number;
  byteLength: number;
  sha256Hex: string;
}

export interface BackupTableManifest {
  table: string;
  rowCount: number;
  parts: BackupPartManifest[];
}

export interface BackupManifest {
  version: 1;
  runId: string;
  triggerType: "cron" | "manual";
  schemaVersion: string;
  startedAt: string;
  completedAt: string;
  consistencyNote: string;
  excludedTables: string[];
  tableCount: number;
  totalRows: number;
  totalBytes: number;
  tables: BackupTableManifest[];
}

export interface BackupRunSummary {
  runId: string;
  status: "completed" | "failed";
  r2Prefix: string;
  manifestKey: string | null;
  manifestSha256Hex: string | null;
  tableCount: number;
  totalRows: number;
  totalBytes: number;
  startedAt: string;
  completedAt: string;
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return encodeHex(new Uint8Array(digest));
}

function padPart(n: number): string {
  return String(n).padStart(4, "0");
}

/**
 * Runs a paged-SELECT JSONL off-site compliance backup of D1 into private R2 (`backups/YYYY-MM-DD/<runId>/`).
 * Consistent point-in-time transactional restore uses Cloudflare D1 Time Travel (see `docs/BACKUP_AND_RETENTION.md`).
 */
export async function runOffsiteD1Backup(
  env: Env,
  triggerType: "cron" | "manual",
  actor?: { id: string; role: string }
): Promise<BackupRunSummary> {
  const db = primaryDb(env.DB);
  const runId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  const datePrefix = startedAt.slice(0, 10);
  const r2Prefix = `backups/${datePrefix}/${runId}`;
  const staleRunningCutoff = new Date(Date.now() - 30 * 60 * 1000).toISOString();

  // Sweep any previously interrupted backup runs stuck in 'running' > 30m (NB7)
  await db.batch([
    db
      .prepare(
        `UPDATE backup_runs
         SET status = 'failed',
             error_message = COALESCE(error_message, 'Backup worker terminated before completion'),
             completed_at = ?1
         WHERE status = 'running' AND started_at < ?2`
      )
      .bind(startedAt, staleRunningCutoff),
    db
      .prepare(
        `INSERT INTO backup_runs (
           id, trigger_type, status, r2_prefix, table_count, total_rows, total_bytes, started_at
         ) VALUES (?1, ?2, 'running', ?3, 0, 0, 0, ?4)`
      )
      .bind(runId, triggerType, r2Prefix, startedAt),
  ]);

  try {
    const schemaMeta = await db
      .prepare("SELECT value FROM system_meta WHERE key = 'schema_version'")
      .first<{ value: string }>();
    const schemaVersion = schemaMeta?.value ?? "unknown";

    const tablesManifest: BackupTableManifest[] = [];
    let totalRows = 0;
    let totalBytes = 0;

    for (const table of BACKUP_EXPORT_TABLES) {
      // Strictly validate identifier comes from the static allowlist
      if (!/^[a-z_]+$/.test(table)) {
        throw new Error(`Invalid backup table identifier: ${table}`);
      }

      const parts: BackupPartManifest[] = [];
      let tableRows = 0;
      let lastRowId = 0;
      let partIndex = 1;
      let bufferChunks: string[] = [];
      let bufferRows = 0;
      let bufferBytes = 0;

      const flushPart = async () => {
        if (bufferChunks.length === 0) return;
        const payload = utf8Encode(bufferChunks.join(""));
        const sha256Hex = await sha256HexBytes(payload);
        const key = `${r2Prefix}/${table}.part-${padPart(partIndex)}.jsonl`;
        await env.DOCS_BUCKET.put(key, payload, {
          httpMetadata: { contentType: "application/x-ndjson; charset=utf-8" },
        });
        parts.push({
          key,
          rowCount: bufferRows,
          byteLength: payload.byteLength,
          sha256Hex,
        });
        totalBytes += payload.byteLength;
        partIndex += 1;
        bufferChunks = [];
        bufferRows = 0;
        bufferBytes = 0;
      };

      while (true) {
        const { results } = await db
          .prepare(
            `SELECT rowid AS _backup_rowid, * FROM ${table} WHERE rowid > ?1 ORDER BY rowid ASC LIMIT ?2`
          )
          .bind(lastRowId, PAGE_SIZE)
          .all<Record<string, unknown>>();

        if (results.length === 0) break;

        for (const rawRow of results) {
          const rid = Number(rawRow._backup_rowid ?? 0);
          if (rid > lastRowId) lastRowId = rid;
          const cleanRow: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(rawRow)) {
            if (k !== "_backup_rowid") cleanRow[k] = v;
          }
          const line = `${JSON.stringify(cleanRow)}\n`;
          const lineBytes = utf8Encode(line).byteLength;

          if (bufferBytes > 0 && bufferBytes + lineBytes > MAX_PART_BYTES) {
            await flushPart();
          }

          bufferChunks.push(line);
          bufferRows += 1;
          bufferBytes += lineBytes;
          tableRows += 1;
          totalRows += 1;
        }

        if (results.length < PAGE_SIZE) break;
      }

      await flushPart();
      tablesManifest.push({
        table,
        rowCount: tableRows,
        parts,
      });
    }

    const completedAt = new Date().toISOString();
    const manifest: BackupManifest = {
      version: 1,
      runId,
      triggerType,
      schemaVersion,
      startedAt,
      completedAt,
      consistencyNote:
        "Off-site compliance JSONL export via paged SELECTs. For consistent point-in-time transactional restore, use Cloudflare D1 Time Travel.",
      excludedTables: [
        "sessions",
        "auth_tokens",
        "email_unsubscribe_tokens",
        "webauthn_challenges",
        "email_change_requests",
        "backup_runs",
      ],
      tableCount: tablesManifest.length,
      totalRows,
      totalBytes,
      tables: tablesManifest,
    };

    const manifestBytes = utf8Encode(JSON.stringify(manifest, null, 2));
    const manifestSha256Hex = await sha256HexBytes(manifestBytes);
    const manifestKey = `${r2Prefix}/manifest.json`;

    await env.DOCS_BUCKET.put(manifestKey, manifestBytes, {
      httpMetadata: { contentType: "application/json; charset=utf-8" },
    });
    totalBytes += manifestBytes.byteLength;

    await db
      .prepare(
        `UPDATE backup_runs
         SET status = 'completed', manifest_key = ?1, table_count = ?2, total_rows = ?3,
             total_bytes = ?4, completed_at = ?5
         WHERE id = ?6`
      )
      .bind(manifestKey, tablesManifest.length, totalRows, totalBytes, completedAt, runId)
      .run();

    await appendAuditLog(env, {
      actorId: actor?.id ?? null,
      actorRole: actor?.role ?? "system",
      action: "backup.completed",
      targetType: "backup_run",
      targetId: runId,
      metadata: {
        triggerType,
        manifestKey,
        manifestSha256Hex,
        tableCount: tablesManifest.length,
        totalRows,
        totalBytes,
      },
    }).catch(() => {});

    return {
      runId,
      status: "completed",
      r2Prefix,
      manifestKey,
      manifestSha256Hex,
      tableCount: tablesManifest.length,
      totalRows,
      totalBytes,
      startedAt,
      completedAt,
    };
  } catch (err) {
    const completedAt = new Date().toISOString();
    const errMsg = (err instanceof Error ? err.message : String(err)).slice(0, 400);
    await db
      .prepare(
        "UPDATE backup_runs SET status = 'failed', error_message = ?1, completed_at = ?2 WHERE id = ?3"
      )
      .bind(errMsg, completedAt, runId)
      .run()
      .catch(() => {});

    await appendAuditLog(env, {
      actorId: actor?.id ?? null,
      actorRole: actor?.role ?? "system",
      action: "backup.failed",
      targetType: "backup_run",
      targetId: runId,
      metadata: { triggerType, error: errMsg },
    }).catch(() => {});

    throw err;
  }
}
