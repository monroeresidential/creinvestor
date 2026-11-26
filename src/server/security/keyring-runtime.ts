import { KeyRing, computeKeyFingerprint, decodeAndValidateMasterKey } from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";

export interface KeyVersionRow {
  version: number;
  fingerprint: string;
  status: "pending" | "active" | "draining" | "retired";
  recovery_confirmed_at: string | null;
}

export type KeyRingState =
  | {
      status: "uninitialized";
      masterKeyValid: boolean;
      masterKeyFingerprint: string | null;
      reason?: string;
    }
  | {
      status: "ok";
      ring: KeyRing;
      warning?: string;
    }
  | {
      status: "rotation_unregistered";
      ring: KeyRing;
      candidateFingerprint: string;
    }
  | {
      status: "rotation_pending";
      ring: KeyRing;
      pendingVersion: number;
      pendingFingerprint: string;
    }
  | {
      status: "rotation_in_progress";
      ring: KeyRing;
      drainingVersion: number;
    }
  | {
      status: "key_mismatch";
      reason: string;
    };

const CACHE_TTL_MS = 10_000;
let cachedState: { cacheKey: string; expiresAt: number; state: KeyRingState } | null = null;

export function invalidateKeyRingCache(): void {
  cachedState = null;
}

async function tryValidateMasterKey(
  raw: string | undefined
): Promise<
  { valid: true; keyBase64: string; fingerprint: string } | { valid: false; reason: string }
> {
  if (!raw || raw.length === 0) {
    return { valid: false, reason: "Missing encryption master key secret" };
  }
  try {
    decodeAndValidateMasterKey(raw);
    const fingerprint = await computeKeyFingerprint(raw);
    return { valid: true, keyBase64: raw, fingerprint };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Invalid encryption master key",
    };
  }
}

/**
 * Indexed O(1)/DISTINCT check across all encrypted column key_version indexes (never scans ciphertexts).
 */
export async function findReferencedEncryptedVersions(
  db: D1DatabaseSession | D1Database
): Promise<number[]> {
  const referenced = new Set<number>();

  const firm = await db
    .prepare(
      "SELECT turnstile_secret_key_version, setup_totp_secret_key_version FROM firm_settings WHERE id = 'default'"
    )
    .first<{
      turnstile_secret_key_version: number | null;
      setup_totp_secret_key_version: number | null;
    }>();
  if (firm?.turnstile_secret_key_version) referenced.add(firm.turnstile_secret_key_version);
  if (firm?.setup_totp_secret_key_version) referenced.add(firm.setup_totp_secret_key_version);

  const { results: userKvs } = await db
    .prepare(
      "SELECT DISTINCT totp_secret_key_version AS kv FROM users WHERE totp_secret_key_version IS NOT NULL"
    )
    .all<{ kv: number }>();
  for (const row of userKvs) {
    referenced.add(row.kv);
  }

  const { results: profileTaxKvs } = await db
    .prepare(
      "SELECT DISTINCT tax_id_key_version AS kv FROM investor_profiles WHERE tax_id_key_version IS NOT NULL"
    )
    .all<{ kv: number }>();
  for (const row of profileTaxKvs) {
    referenced.add(row.kv);
  }

  const { results: docDekKvs } = await db
    .prepare("SELECT DISTINCT dek_key_version AS kv FROM documents")
    .all<{ kv: number }>();
  for (const row of docDekKvs) {
    referenced.add(row.kv);
  }

  const { results: docMacKvs } = await db
    .prepare("SELECT DISTINCT meta_mac_key_version AS kv FROM documents")
    .all<{ kv: number }>();
  for (const row of docMacKvs) {
    referenced.add(row.kv);
  }

  const { results: bankKvs } = await db
    .prepare("SELECT DISTINCT bank_key_version AS kv FROM bank_accounts")
    .all<{ kv: number }>();
  for (const row of bankKvs) {
    referenced.add(row.kv);
  }

  const { results: webhookKvs } = await db
    .prepare("SELECT DISTINCT signing_secret_key_version AS kv FROM webhooks")
    .all<{ kv: number }>();
  for (const row of webhookKvs) {
    referenced.add(row.kv);
  }

  return [...referenced].sort((a, b) => a - b);
}

/**
 * Evaluates loaded secrets against D1 `key_versions` according to Plan v5 + short isolate cache:
 * - Uninitialized (setup incomplete & no key_versions): validates ENCRYPTION_MASTER_KEY format.
 * - Setup complete but key_versions empty: fails closed with `key_mismatch` (503).
 * - Normal: ENCRYPTION_MASTER_KEY matches active v{N}; unused _PREVIOUS warns (not 503).
 * - Rotation (unregistered new key): _PREVIOUS matches active v{N}; writes stay on v{N}.
 * - Rotation (pending v{N+1}): main matches pending v{N+1}, _PREVIOUS matches active v{N}; writes stay on v{N}.
 * - Rotation (in progress): main matches active v{N+1}, _PREVIOUS matches draining/prior v{N}; writes use v{N+1}.
 * - Error (503): active v{N} matches neither secret, OR live rows still reference a version not loaded in ring.
 */
export async function resolveKeyRingState(
  env: Env,
  options?: { bypassCache?: boolean }
): Promise<KeyRingState> {
  const cacheKey = `${env.ENCRYPTION_MASTER_KEY ?? ""}|${env.ENCRYPTION_MASTER_KEY_PREVIOUS ?? ""}`;
  if (
    !options?.bypassCache &&
    cachedState &&
    cachedState.cacheKey === cacheKey &&
    Date.now() < cachedState.expiresAt
  ) {
    return cachedState.state;
  }

  const state = await computeKeyRingState(env);
  // Only cache healthy states briefly; never cache key_mismatch so secret recovery takes effect immediately.
  if (state.status !== "key_mismatch") {
    cachedState = { cacheKey, expiresAt: Date.now() + CACHE_TTL_MS, state };
  } else {
    cachedState = null;
  }
  return state;
}

async function computeKeyRingState(env: Env): Promise<KeyRingState> {
  const db = primaryDb(env.DB);
  const [{ results: rows }, firmRow] = await Promise.all([
    db
      .prepare(
        "SELECT version, fingerprint, status, recovery_confirmed_at FROM key_versions ORDER BY version ASC"
      )
      .all<KeyVersionRow>(),
    db
      .prepare("SELECT setup_step FROM firm_settings WHERE id = 'default'")
      .first<{ setup_step: number }>(),
  ]);

  const setupCompleted = (firmRow?.setup_step ?? 0) >= 2;
  const mainCheck = await tryValidateMasterKey(env.ENCRYPTION_MASTER_KEY);
  const prevRaw = env.ENCRYPTION_MASTER_KEY_PREVIOUS;
  const prevSet = typeof prevRaw === "string" && prevRaw.length > 0;
  const prevCheck = prevSet ? await tryValidateMasterKey(prevRaw) : null;

  if (rows.length === 0) {
    if (setupCompleted) {
      return {
        status: "key_mismatch",
        reason: "Setup is marked complete but key_versions table is empty",
      };
    }
    if (!mainCheck.valid) {
      return {
        status: "uninitialized",
        masterKeyValid: false,
        masterKeyFingerprint: null,
        reason: mainCheck.reason,
      };
    }
    return {
      status: "uninitialized",
      masterKeyValid: true,
      masterKeyFingerprint: mainCheck.fingerprint,
    };
  }

  const activeRow = rows.find((r) => r.status === "active");
  if (!activeRow) {
    return {
      status: "key_mismatch",
      reason: "No active key version found in key_versions table",
    };
  }
  const pendingRow = rows.find((r) => r.status === "pending") ?? null;
  const drainingRow = rows.find((r) => r.status === "draining") ?? null;

  const mainMatchesActive = mainCheck.valid && mainCheck.fingerprint === activeRow.fingerprint;
  const prevMatchesActive =
    prevCheck !== null && prevCheck.valid && prevCheck.fingerprint === activeRow.fingerprint;

  // Case 1 & Case 4: ENCRYPTION_MASTER_KEY matches active v{N}
  if (mainMatchesActive && mainCheck.valid) {
    const entries: Array<{ version: number; keyBase64: string; expectedFingerprint: string }> = [
      {
        version: activeRow.version,
        keyBase64: mainCheck.keyBase64,
        expectedFingerprint: activeRow.fingerprint,
      },
    ];
    let matchedOldVersion: number | null = null;
    let warning: string | undefined;

    if (prevSet) {
      if (prevCheck && prevCheck.valid) {
        const matchedOld = rows.find(
          (r) => r.version !== activeRow.version && r.fingerprint === prevCheck.fingerprint
        );
        if (matchedOld) {
          entries.push({
            version: matchedOld.version,
            keyBase64: prevCheck.keyBase64,
            expectedFingerprint: matchedOld.fingerprint,
          });
          matchedOldVersion = matchedOld.version;
        } else {
          warning =
            "ENCRYPTION_MASTER_KEY_PREVIOUS is set but does not match any registered key version and can be removed";
        }
      } else {
        warning =
          "ENCRYPTION_MASTER_KEY_PREVIOUS is set to an invalid value and does not match any registered key version";
      }
    }

    const ring = await KeyRing.create({
      activeVersion: activeRow.version,
      entries,
    });
    const loadedSet = new Set(ring.versions());
    const referenced = await findReferencedEncryptedVersions(db);
    const unloaded = referenced.filter((v) => !loadedSet.has(v));
    if (unloaded.length > 0) {
      return {
        status: "key_mismatch",
        reason: `Encrypted records still reference unloaded key version(s): ${unloaded
          .map((v) => `v${v}`)
          .join(", ")}. Restore ENCRYPTION_MASTER_KEY_PREVIOUS and run key-rotation reencrypt/finalize.`,
      };
    }

    if (drainingRow && matchedOldVersion === drainingRow.version) {
      return {
        status: "rotation_in_progress",
        ring,
        drainingVersion: drainingRow.version,
      };
    }
    if (drainingRow && matchedOldVersion !== drainingRow.version) {
      return {
        status: "key_mismatch",
        reason: `Key v${drainingRow.version} is still draining; keep it in ENCRYPTION_MASTER_KEY_PREVIOUS until finalized`,
      };
    }
    if (matchedOldVersion !== null) {
      return {
        status: "rotation_in_progress",
        ring,
        drainingVersion: matchedOldVersion,
      };
    }
    return warning ? { status: "ok", ring, warning } : { status: "ok", ring };
  }

  // Case 2 & Case 3: Rotation window — _PREVIOUS matches active v{N}, main holds candidate new key
  if (prevMatchesActive && prevCheck && prevCheck.valid) {
    if (!mainCheck.valid) {
      return {
        status: "key_mismatch",
        reason: `ENCRYPTION_MASTER_KEY is invalid during rotation window: ${mainCheck.reason}`,
      };
    }

    const ring = await KeyRing.create({
      activeVersion: activeRow.version,
      entries: [
        {
          version: activeRow.version,
          keyBase64: prevCheck.keyBase64,
          expectedFingerprint: activeRow.fingerprint,
        },
      ],
    });
    const loadedSet = new Set(ring.versions());
    const referenced = await findReferencedEncryptedVersions(db);
    const unloaded = referenced.filter((v) => !loadedSet.has(v));
    if (unloaded.length > 0) {
      return {
        status: "key_mismatch",
        reason: `Encrypted records reference unloaded key version(s): ${unloaded
          .map((v) => `v${v}`)
          .join(", ")}`,
      };
    }

    if (pendingRow && mainCheck.fingerprint === pendingRow.fingerprint) {
      return {
        status: "rotation_pending",
        ring,
        pendingVersion: pendingRow.version,
        pendingFingerprint: pendingRow.fingerprint,
      };
    }

    const existingOther = rows.find((r) => r.fingerprint === mainCheck.fingerprint);
    if (existingOther) {
      return {
        status: "key_mismatch",
        reason: `ENCRYPTION_MASTER_KEY matches older/retired key v${existingOther.version} instead of a fresh rotation key`,
      };
    }

    return {
      status: "rotation_unregistered",
      ring,
      candidateFingerprint: mainCheck.fingerprint,
    };
  }

  return {
    status: "key_mismatch",
    reason: `Active key version v${activeRow.version} does not match ENCRYPTION_MASTER_KEY or ENCRYPTION_MASTER_KEY_PREVIOUS`,
  };
}
