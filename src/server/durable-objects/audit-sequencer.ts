import { DurableObject } from "cloudflare:workers";
import {
  AUDIT_GENESIS_HASH,
  AUDIT_ROTATION_ACTION,
  KeyRing,
  createAuditRotationCheckpoint,
  encodeHex,
  signAuditEntry,
  type AuditChainEntryPayload,
  type SignedAuditChainEntry,
} from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { resolveKeyRingState } from "@server/security/keyring-runtime";

export interface AppendAuditRequest {
  actorId: string | null;
  actorRole: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  metadata?: Record<string, unknown> | null;
  rotationOldVersion?: number;
  bootstrapVersion?: number;
}

interface AuditStateRow extends Record<string, SqlStorageValue> {
  head_seq: number;
  head_hash: string;
  head_key_version: number;
  replicated_up_to_seq: number;
  anchored_up_to_seq: number;
}

interface StoredAuditRow extends Record<string, SqlStorageValue> {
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

const ANCHOR_BATCH_LIMIT = 1000;
const REPLICATE_BATCH_LIMIT = 100;

/**
 * Singleton SQLite-backed Durable Object serializing all audit-log chain appends.
 * - Promise-chain mutex (`try/finally` recovery) guarantees zero forked chains under concurrent I/O.
 * - If active key version advanced and the ring holds the previous head version, automatically writes
 *   the monotonic `key.rotate` checkpoint inside the mutex so rotation can never wedge audit writes (H2).
 * - Batched D1 replication (`db.batch`) runs outside the critical SQLite append mutex with alarm retry (M1).
 * - R2 anchoring is bounded (`LIMIT 1000`), header-signed with `auditChainKey`, and conditional `onlyIf` (L10).
 */
export class AuditSequencer extends DurableObject<Env> {
  private initialized = false;
  private appendMutexTail: Promise<void> = Promise.resolve();
  private replicateInFlight: Promise<void> | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS audit_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        head_seq INTEGER NOT NULL,
        head_hash TEXT NOT NULL,
        head_key_version INTEGER NOT NULL,
        replicated_up_to_seq INTEGER NOT NULL,
        anchored_up_to_seq INTEGER NOT NULL
      );
      INSERT OR IGNORE INTO audit_state (id, head_seq, head_hash, head_key_version, replicated_up_to_seq, anchored_up_to_seq)
      VALUES (1, 0, '${AUDIT_GENESIS_HASH}', 0, 0, 0);

      CREATE TABLE IF NOT EXISTS audit_entries (
        seq INTEGER PRIMARY KEY NOT NULL,
        key_version INTEGER NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        actor_id TEXT,
        actor_role TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT,
        metadata_json TEXT NOT NULL,
        rotation_prev_mac TEXT,
        rotation_prev_key_version INTEGER
      );
    `);
    this.initialized = true;
  }

  private withAppendMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.appendMutexTail.catch(() => {}).then(fn);
    this.appendMutexTail = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private getState(): AuditStateRow {
    return this.ctx.storage.sql
      .exec<AuditStateRow>(
        "SELECT head_seq, head_hash, head_key_version, replicated_up_to_seq, anchored_up_to_seq FROM audit_state WHERE id = 1"
      )
      .one();
  }

  private async resolveSigningRing(bootstrapVersion?: number): Promise<KeyRing> {
    const state = await resolveKeyRingState(this.env, { bypassCache: true });
    if (
      state.status === "ok" ||
      state.status === "rotation_unregistered" ||
      state.status === "rotation_pending" ||
      state.status === "rotation_in_progress"
    ) {
      return state.ring;
    }
    if (
      state.status === "uninitialized" &&
      bootstrapVersion === 1 &&
      this.env.ENCRYPTION_MASTER_KEY
    ) {
      return KeyRing.create({
        activeVersion: 1,
        entries: [{ version: 1, keyBase64: this.env.ENCRYPTION_MASTER_KEY }],
      });
    }
    throw new Error(`AuditSequencer cannot sign: key ring state is ${state.status}`);
  }

  private insertEntrySqlite(signed: SignedAuditChainEntry): void {
    this.ctx.storage.sql.exec(
      `INSERT INTO audit_entries
       (seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      signed.seq,
      signed.keyVersion,
      signed.prevHash,
      signed.entryHash,
      signed.timestamp,
      signed.actorId,
      signed.actorRole,
      signed.action,
      signed.targetType,
      signed.targetId,
      signed.metadataJson,
      signed.rotationPrevMac ?? null,
      signed.rotationPrevKeyVersion ?? null
    );
    this.ctx.storage.sql.exec(
      "UPDATE audit_state SET head_seq = ?, head_hash = ?, head_key_version = ? WHERE id = 1",
      signed.seq,
      signed.entryHash,
      signed.keyVersion
    );
  }

  private async replicatePendingToD1(): Promise<void> {
    if (this.replicateInFlight) {
      return this.replicateInFlight;
    }
    this.replicateInFlight = (async () => {
      try {
        while (true) {
          const state = this.getState();
          const pending = this.ctx.storage.sql
            .exec<StoredAuditRow>(
              `SELECT seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version
               FROM audit_entries WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
              state.replicated_up_to_seq,
              REPLICATE_BATCH_LIMIT
            )
            .toArray();

          if (pending.length === 0) {
            return;
          }

          const db = primaryDb(this.env.DB);
          const statements = pending.map((row) =>
            db
              .prepare(
                `INSERT OR IGNORE INTO audit_logs
                 (seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`
              )
              .bind(
                row.seq,
                row.key_version,
                row.prev_hash,
                row.entry_hash,
                row.timestamp,
                row.actor_id,
                row.actor_role,
                row.action,
                row.target_type,
                row.target_id,
                row.metadata_json,
                row.rotation_prev_mac,
                row.rotation_prev_key_version
              )
          );
          await db.batch(statements);
          const lastSeq = pending[pending.length - 1]!.seq;
          this.ctx.storage.sql.exec(
            "UPDATE audit_state SET replicated_up_to_seq = ? WHERE id = 1",
            lastSeq
          );
          // Continue looping until zero pending rows remain so concurrent appends are never left behind (L-a).
        }
      } catch {
        await this.ctx.storage.setAlarm(Date.now() + 10_000);
      } finally {
        this.replicateInFlight = null;
        const post = this.getState();
        if (post.replicated_up_to_seq < post.head_seq) {
          await this.ctx.storage.setAlarm(Date.now() + 5_000);
        }
      }
    })();
    return this.replicateInFlight;
  }

  private async appendSerialized(req: AppendAuditRequest): Promise<SignedAuditChainEntry> {
    let state = this.getState();
    const ring = await this.resolveSigningRing(req.bootstrapVersion);
    const timestamp = new Date().toISOString();

    if (req.action === AUDIT_ROTATION_ACTION) {
      const oldVersion = req.rotationOldVersion ?? state.head_key_version;
      // Idempotent guard: if checkpoint to activeVersion was already written, don't duplicate.
      if (state.head_key_version === ring.activeVersion) {
        const existing = this.ctx.storage.sql
          .exec<StoredAuditRow>(
            "SELECT * FROM audit_entries WHERE seq = ?",
            state.head_seq
          )
          .one();
        return {
          seq: existing.seq,
          keyVersion: existing.key_version,
          prevHash: existing.prev_hash,
          entryHash: existing.entry_hash,
          timestamp: existing.timestamp,
          actorId: existing.actor_id,
          actorRole: existing.actor_role,
          action: existing.action,
          targetType: existing.target_type,
          targetId: existing.target_id,
          metadataJson: existing.metadata_json,
          rotationPrevMac: existing.rotation_prev_mac,
          rotationPrevKeyVersion: existing.rotation_prev_key_version,
        };
      }
      if (state.head_key_version !== 0 && oldVersion !== state.head_key_version) {
        throw new Error(
          `Rotation checkpoint oldVersion v${oldVersion} must match chain head key version v${state.head_key_version}`
        );
      }
      const signed = await createAuditRotationCheckpoint(ring, {
        oldVersion,
        prevHash: state.head_hash,
        entry: {
          seq: state.head_seq + 1,
          timestamp,
          actorId: req.actorId,
          actorRole: req.actorRole,
          action: AUDIT_ROTATION_ACTION,
          targetType: req.targetType,
          targetId: req.targetId,
          metadata: req.metadata ?? null,
        },
      });
      this.insertEntrySqlite(signed);
      return signed;
    }

    // Auto-checkpoint inside the mutex if activeVersion advanced while old version is still loaded (H2).
    if (state.head_key_version !== 0 && ring.activeVersion > state.head_key_version) {
      if (!ring.has(state.head_key_version)) {
        throw new Error(
          `Cannot advance audit chain from v${state.head_key_version} to v${ring.activeVersion}: previous key not loaded`
        );
      }
      const autoCheckpoint = await createAuditRotationCheckpoint(ring, {
        oldVersion: state.head_key_version,
        prevHash: state.head_hash,
        entry: {
          seq: state.head_seq + 1,
          timestamp,
          actorId: req.actorId,
          actorRole: req.actorRole,
          action: AUDIT_ROTATION_ACTION,
          targetType: "key_version",
          targetId: `v${ring.activeVersion}`,
          metadata: {
            fromVersion: state.head_key_version,
            toVersion: ring.activeVersion,
            autoGenerated: true,
          },
        },
      });
      this.insertEntrySqlite(autoCheckpoint);
      state = this.getState();
    } else if (state.head_key_version !== 0 && ring.activeVersion < state.head_key_version) {
      throw new Error(
        `Cannot append audit entry under older v${ring.activeVersion} while chain head is v${state.head_key_version}`
      );
    }

    const payload: AuditChainEntryPayload = {
      seq: state.head_seq + 1,
      timestamp,
      actorId: req.actorId,
      actorRole: req.actorRole,
      action: req.action,
      targetType: req.targetType,
      targetId: req.targetId,
      metadata: req.metadata ?? null,
    };
    const signed = await signAuditEntry(ring, {
      prevHash: state.head_hash,
      entry: payload,
    });
    this.insertEntrySqlite(signed);
    return signed;
  }

  private async anchorToR2(): Promise<{
    anchored: boolean;
    r2Key?: string;
    count: number;
    hasMore: boolean;
  }> {
    const state = this.getState();
    const unanchored = this.ctx.storage.sql
      .exec<StoredAuditRow>(
        `SELECT seq, key_version, prev_hash, entry_hash, timestamp, actor_id, actor_role, action, target_type, target_id, metadata_json, rotation_prev_mac, rotation_prev_key_version
         FROM audit_entries WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
        state.anchored_up_to_seq,
        ANCHOR_BATCH_LIMIT
      )
      .toArray();

    if (unanchored.length === 0) {
      return { anchored: false, count: 0, hasMore: false };
    }

    const ring = await this.resolveSigningRing();
    const firstRow = unanchored[0]!;
    const lastRow = unanchored[unanchored.length - 1]!;
    const r2Key = `audit-anchors/seq-${String(firstRow.seq).padStart(12, "0")}-${String(lastRow.seq).padStart(12, "0")}.jsonl`;

    const headerPayload = {
      type: "creinvestor_audit_anchor_v1",
      anchoredAt: new Date().toISOString(),
      fromSeq: firstRow.seq,
      toSeq: lastRow.seq,
      startingPrevHash: firstRow.prev_hash,
      startingKeyVersion:
        firstRow.action === AUDIT_ROTATION_ACTION && firstRow.rotation_prev_key_version
          ? firstRow.rotation_prev_key_version
          : firstRow.key_version,
      headHash: lastRow.entry_hash,
      headKeyVersion: lastRow.key_version,
      entryCount: unanchored.length,
    };
    const sigBuf = await crypto.subtle.sign(
      "HMAC",
      ring.active().getAuditChainKey(),
      utf8Encode(JSON.stringify(headerPayload))
    );
    const signedHeader = JSON.stringify({
      ...headerPayload,
      signatureKeyVersion: ring.activeVersion,
      headerSignature: encodeHex(new Uint8Array(sigBuf)),
    });

    const lines = [
      signedHeader,
      ...unanchored.map((row) =>
        JSON.stringify({
          seq: row.seq,
          keyVersion: row.key_version,
          prevHash: row.prev_hash,
          entryHash: row.entry_hash,
          timestamp: row.timestamp,
          actorId: row.actor_id,
          actorRole: row.actor_role,
          action: row.action,
          targetType: row.target_type,
          targetId: row.target_id,
          metadataJson: row.metadata_json,
          rotationPrevMac: row.rotation_prev_mac,
          rotationPrevKeyVersion: row.rotation_prev_key_version,
        })
      ),
    ].join("\n");

    // Conditional put prevents overwriting an existing anchor object; check return value before advancing (L-b).
    const putResult = await this.env.DOCS_BUCKET.put(r2Key, `${lines}\n`, {
      httpMetadata: { contentType: "application/x-ndjson" },
      onlyIf: { etagDoesNotMatch: "*" },
    });
    if (putResult === null) {
      throw new Error(`Audit anchor object already exists at ${r2Key}; refusing to overwrite`);
    }

    this.ctx.storage.sql.exec(
      "UPDATE audit_state SET anchored_up_to_seq = ? WHERE id = 1",
      lastRow.seq
    );

    const hasMore = lastRow.seq < state.head_seq;
    return { anchored: true, r2Key, count: unanchored.length, hasMore };
  }

  override async alarm(): Promise<void> {
    this.ensureSchema();
    await this.replicatePendingToD1();
  }

  override async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json({ status: "ok", durableObject: "AuditSequencer" });
    }

    if (url.pathname === "/state" && request.method === "GET") {
      const state = this.getState();
      return Response.json({
        headSeq: state.head_seq,
        headHash: state.head_hash,
        headKeyVersion: state.head_key_version,
        replicatedUpToSeq: state.replicated_up_to_seq,
        anchoredUpToSeq: state.anchored_up_to_seq,
      });
    }

    if (url.pathname === "/append" && request.method === "POST") {
      const body = (await request.json()) as AppendAuditRequest;
      try {
        const signed = await this.withAppendMutex(() => this.appendSerialized(body));
        // Replicate outside the append mutex; re-run once if concurrent appends landed mid-batch (M1, L-a).
        await this.replicatePendingToD1();
        if (this.getState().replicated_up_to_seq < signed.seq) {
          await this.replicatePendingToD1();
        }
        return Response.json({ ok: true, entry: signed }, { status: 201 });
      } catch (err) {
        return Response.json(
          { ok: false, error: err instanceof Error ? err.message : "Audit append failed" },
          { status: 500 }
        );
      }
    }

    if (url.pathname === "/anchor" && request.method === "POST") {
      try {
        const result = await this.withAppendMutex(() => this.anchorToR2());
        return Response.json({ ok: true, ...result });
      } catch (err) {
        return Response.json(
          { ok: false, error: err instanceof Error ? err.message : "Audit anchor failed" },
          { status: 500 }
        );
      }
    }

    return new Response("Not Found", { status: 404 });
  }
}
