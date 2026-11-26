import { encodeHex, timingSafeEqualBytes, utf8Encode } from "./encoding";
import { CryptoError } from "./errors";
import { assertValidKeyVersion, type KeyRing } from "./keys";

export const AUDIT_GENESIS_HASH = "0".repeat(64);
export const AUDIT_ROTATION_ACTION = "key.rotate";

const HEX64_RE = /^[0-9a-f]{64}$/;
const NO_DELIM_RE = /^[^|\r\n]*$/;

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue | undefined };

export interface AuditChainEntryPayload {
  seq: number;
  timestamp: string;
  actorId: string | null;
  actorRole: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  metadata?: Record<string, unknown> | null;
}

/**
 * Signed audit entry persisted in storage.
 * Only carries canonical `metadataJson` (never unauthenticated `metadata` objects);
 * display callers must parse `JSON.parse(entry.metadataJson)`.
 */
export interface SignedAuditChainEntry extends Omit<AuditChainEntryPayload, "metadata"> {
  keyVersion: number;
  prevHash: string;
  entryHash: string;
  metadataJson: string;
  rotationPrevMac?: string | null;
  rotationPrevKeyVersion?: number | null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Strict deterministic JSON serializer guaranteed identical across JSON.stringify / JSON.parse round-trips.
 * - Omits `undefined` object properties (matching JSON.stringify).
 * - Rejects non-plain objects (Date, Map, Set, RegExp, Error, class instances), functions, symbols,
 *   BigInt, NaN/Infinity, sparse arrays, undefined array elements, lone surrogates, and cycles.
 */
export function canonicalizeMetadataJson(
  value: unknown,
  seen = new Set<object>()
): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CryptoError("INVALID_PARAMETER", "Audit metadata numbers must be finite");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    if (!value.isWellFormed()) {
      throw new CryptoError(
        "INVALID_PARAMETER",
        "Audit metadata strings must be well-formed UTF-16"
      );
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new CryptoError("INVALID_PARAMETER", "Audit metadata contains a circular reference");
    }
    seen.add(value);
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (!(i in value)) {
        throw new CryptoError("INVALID_PARAMETER", "Audit metadata cannot contain sparse arrays");
      }
      const item = value[i];
      if (item === undefined) {
        throw new CryptoError(
          "INVALID_PARAMETER",
          "Audit metadata array elements cannot be undefined (use null)"
        );
      }
      parts.push(canonicalizeMetadataJson(item, seen));
    }
    seen.delete(value);
    return `[${parts.join(",")}]`;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) {
      throw new CryptoError("INVALID_PARAMETER", "Audit metadata contains a circular reference");
    }
    seen.add(value);
    const keys = Object.keys(value).sort();
    const parts: string[] = [];
    for (const key of keys) {
      if (!key.isWellFormed()) {
        throw new CryptoError("INVALID_PARAMETER", "Audit metadata keys must be well-formed UTF-16");
      }
      const prop = value[key];
      if (prop === undefined) {
        continue;
      }
      parts.push(`${JSON.stringify(key)}:${canonicalizeMetadataJson(prop, seen)}`);
    }
    seen.delete(value);
    return `{${parts.join(",")}}`;
  }

  throw new CryptoError(
    "INVALID_PARAMETER",
    `Unsupported value type in audit metadata: ${Object.prototype.toString.call(value)}`
  );
}

function encodeNullable(value: string | null, name: string): string {
  if (value === null) {
    return "~";
  }
  if (!NO_DELIM_RE.test(value)) {
    throw new CryptoError("INVALID_PARAMETER", `Audit field ${name} contains forbidden delimiter`);
  }
  return `s:${value}`;
}

function encodeRequired(value: string, name: string): string {
  if (!NO_DELIM_RE.test(value)) {
    throw new CryptoError("INVALID_PARAMETER", `Audit field ${name} contains forbidden delimiter`);
  }
  return value;
}

export function canonicalizeAuditPayload(
  entry: AuditChainEntryPayload,
  options?: {
    precomputedMetadataJson?: string;
    rotationFromKeyVersion?: number;
  }
): { canonical: string; metadataJson: string } {
  if (!Number.isInteger(entry.seq) || entry.seq < 1) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      `Audit seq must be a positive integer (got ${entry.seq})`
    );
  }

  let metadataJson: string;
  if (options?.precomputedMetadataJson !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(options.precomputedMetadataJson);
    } catch (err) {
      throw new CryptoError("INVALID_PARAMETER", "Provided metadataJson is not valid JSON", {
        cause: err,
      });
    }
    metadataJson = canonicalizeMetadataJson(parsed);
    if (options.precomputedMetadataJson !== metadataJson) {
      throw new CryptoError("INVALID_PARAMETER", "Provided metadataJson is not canonical");
    }
  } else {
    metadataJson = canonicalizeMetadataJson(entry.metadata ?? null);
  }

  const parts = [
    "v1",
    `seq:${entry.seq}`,
    `ts:${encodeRequired(entry.timestamp, "timestamp")}`,
    `actor:${encodeNullable(entry.actorId, "actorId")}`,
    `role:${encodeNullable(entry.actorRole, "actorRole")}`,
    `action:${encodeRequired(entry.action, "action")}`,
    `target_type:${encodeRequired(entry.targetType, "targetType")}`,
    `target_id:${encodeNullable(entry.targetId, "targetId")}`,
    `meta:${metadataJson}`,
  ];

  if (entry.action === AUDIT_ROTATION_ACTION) {
    if (options?.rotationFromKeyVersion === undefined) {
      throw new CryptoError(
        "INVALID_PARAMETER",
        "rotationFromKeyVersion is required when canonicalizing a key.rotate entry"
      );
    }
    assertValidKeyVersion(options.rotationFromKeyVersion, "rotationFromKeyVersion");
    parts.push(`rot_from:${options.rotationFromKeyVersion}`);
  } else if (options?.rotationFromKeyVersion !== undefined) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      "rotationFromKeyVersion is only valid for key.rotate entries"
    );
  }

  return { canonical: parts.join("|"), metadataJson };
}

async function computeAuditEntryHashForVersion(
  ring: KeyRing,
  input: {
    keyVersion: number;
    prevHash: string;
    entry: AuditChainEntryPayload;
    metadataJson?: string;
    rotationFromKeyVersion?: number;
  }
): Promise<{ entryHash: string; metadataJson: string }> {
  assertValidKeyVersion(input.keyVersion);
  if (!HEX64_RE.test(input.prevHash)) {
    throw new CryptoError("INVALID_PARAMETER", "prevHash must be a 64-char lowercase hex string");
  }
  const key = ring.get(input.keyVersion).getAuditChainKey();
  const { canonical, metadataJson } = canonicalizeAuditPayload(input.entry, {
    precomputedMetadataJson: input.metadataJson,
    rotationFromKeyVersion: input.rotationFromKeyVersion,
  });
  const sig = await crypto.subtle.sign("HMAC", key, utf8Encode(`${input.prevHash}|${canonical}`));
  return { entryHash: encodeHex(new Uint8Array(sig)), metadataJson };
}

/**
 * Signs a new audit entry strictly under `ring.activeVersion` and returns both `entryHash`
 * and the exact canonical `metadataJson` string to persist in storage.
 */
export async function signAuditEntry(
  ring: KeyRing,
  input: {
    prevHash: string;
    entry: AuditChainEntryPayload;
  }
): Promise<SignedAuditChainEntry> {
  if (input.entry.action === AUDIT_ROTATION_ACTION) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      `Use createAuditRotationCheckpoint for ${AUDIT_ROTATION_ACTION} entries`
    );
  }
  const { entryHash, metadataJson } = await computeAuditEntryHashForVersion(ring, {
    keyVersion: ring.activeVersion,
    prevHash: input.prevHash,
    entry: input.entry,
  });
  const { metadata: _ignored, ...rest } = input.entry;
  return {
    ...rest,
    keyVersion: ring.activeVersion,
    prevHash: input.prevHash,
    entryHash,
    metadataJson,
  };
}

/**
 * Creates a monotonic forward dual-MAC audit rotation checkpoint transitioning
 * from `oldVersion` to `ring.activeVersion` (`newVersion > oldVersion`).
 */
export async function createAuditRotationCheckpoint(
  ring: KeyRing,
  input: {
    oldVersion: number;
    prevHash: string;
    entry: AuditChainEntryPayload;
  }
): Promise<SignedAuditChainEntry> {
  const newVersion = ring.activeVersion;
  assertValidKeyVersion(input.oldVersion, "oldVersion");
  assertValidKeyVersion(newVersion, "newVersion");
  if (newVersion <= input.oldVersion) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      `Audit rotation checkpoint requires activeVersion (v${newVersion}) > oldVersion (v${input.oldVersion})`
    );
  }
  if (input.entry.action !== AUDIT_ROTATION_ACTION) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      `Audit rotation checkpoint action must be "${AUDIT_ROTATION_ACTION}"`
    );
  }

  const [oldResult, newResult] = await Promise.all([
    computeAuditEntryHashForVersion(ring, {
      keyVersion: input.oldVersion,
      prevHash: input.prevHash,
      entry: input.entry,
      rotationFromKeyVersion: input.oldVersion,
    }),
    computeAuditEntryHashForVersion(ring, {
      keyVersion: newVersion,
      prevHash: input.prevHash,
      entry: input.entry,
      rotationFromKeyVersion: input.oldVersion,
    }),
  ]);

  const { metadata: _ignored, ...rest } = input.entry;
  return {
    ...rest,
    keyVersion: newVersion,
    prevHash: input.prevHash,
    entryHash: newResult.entryHash,
    metadataJson: newResult.metadataJson,
    rotationPrevMac: oldResult.entryHash,
    rotationPrevKeyVersion: input.oldVersion,
  };
}

export interface VerifyAuditChainOptions {
  /** For post-retirement slices, MUST come from the R2 Bucket Lock anchor, never the untrusted DB row. */
  startingPrevHash?: string;
  startingSeq?: number;
  /** Required whenever `startingPrevHash` is supplied so rotation transitions at the slice start are checked. */
  startingKeyVersion?: number;
  /** Defaults to `ring.activeVersion` to prevent truncation-back-to-old-key attacks. */
  expectedFinalKeyVersion?: number;
  /** Optional expected final head hash (e.g. from AuditSequencer / R2 anchor). */
  expectedHeadHash?: string;
  /** Optional expected final sequence number. */
  expectedHeadSeq?: number;
  requireRotationPrevVerification?: boolean;
}

export async function verifyAuditChain(
  ring: KeyRing,
  entries: SignedAuditChainEntry[],
  options?: VerifyAuditChainOptions
): Promise<{ valid: true } | { valid: false; failedSeq: number; reason: string }> {
  const startingSeq = options?.startingSeq ?? 1;
  if (options?.startingPrevHash !== undefined && options.startingKeyVersion === undefined) {
    return {
      valid: false,
      failedSeq: startingSeq,
      reason: "startingKeyVersion is required whenever startingPrevHash is provided",
    };
  }

  let expectedPrevHash = options?.startingPrevHash ?? AUDIT_GENESIS_HASH;
  let expectedSeq = startingSeq;
  let currentKeyVersion: number | null = options?.startingKeyVersion ?? null;
  const requireRotationPrev = options?.requireRotationPrevVerification ?? false;

  if (entries.length === 0) {
    if (options?.expectedHeadHash !== undefined || options?.expectedHeadSeq !== undefined) {
      return {
        valid: false,
        failedSeq: startingSeq,
        reason: "Cannot satisfy expectedHeadHash/expectedHeadSeq with empty audit slice",
      };
    }
    return { valid: true };
  }

  let lastEntry: SignedAuditChainEntry | null = null;

  for (const entry of entries) {
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: `Expected seq ${expectedSeq}, got ${entry.seq}`,
      };
    }
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: "prevHash does not match previous entryHash",
      };
    }
    if (!ring.has(entry.keyVersion)) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: `Key version v${entry.keyVersion} not loaded in KeyRing`,
      };
    }

    const isRotationAction = entry.action === AUDIT_ROTATION_ACTION;
    const hasAnyRotationField =
      entry.rotationPrevMac != null || entry.rotationPrevKeyVersion != null;

    if (isRotationAction && (!entry.rotationPrevMac || entry.rotationPrevKeyVersion == null)) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: "Rotation checkpoint entry is missing rotationPrevMac or rotationPrevKeyVersion",
      };
    }
    if (!isRotationAction && hasAnyRotationField) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: "Non-rotation entry must not carry rotation checkpoint MAC fields",
      };
    }

    if (isRotationAction) {
      const prevKeyVer = entry.rotationPrevKeyVersion!;
      if (!HEX64_RE.test(entry.rotationPrevMac!)) {
        return {
          valid: false,
          failedSeq: entry.seq,
          reason: "rotationPrevMac must be a 64-char lowercase hex string",
        };
      }
      if (entry.keyVersion <= prevKeyVer) {
        return {
          valid: false,
          failedSeq: entry.seq,
          reason: `Rotation checkpoint must advance key version forward (v${prevKeyVer} -> v${entry.keyVersion})`,
        };
      }
      if (currentKeyVersion !== null && prevKeyVer !== currentKeyVersion) {
        return {
          valid: false,
          failedSeq: entry.seq,
          reason: `Rotation checkpoint rotationPrevKeyVersion v${prevKeyVer} does not match current chain key version v${currentKeyVersion}`,
        };
      }
    } else if (currentKeyVersion !== null && entry.keyVersion !== currentKeyVersion) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: `Unexpected key version change from v${currentKeyVersion} to v${entry.keyVersion} without a rotation checkpoint`,
      };
    }

    let computed: { entryHash: string; metadataJson: string };
    try {
      computed = await computeAuditEntryHashForVersion(ring, {
        keyVersion: entry.keyVersion,
        prevHash: entry.prevHash,
        entry,
        metadataJson: entry.metadataJson,
        rotationFromKeyVersion: isRotationAction ? entry.rotationPrevKeyVersion! : undefined,
      });
    } catch (err) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: err instanceof Error ? err.message : "Failed to canonicalize audit entry",
      };
    }

    if (!timingSafeEqualBytes(utf8Encode(computed.entryHash), utf8Encode(entry.entryHash))) {
      return {
        valid: false,
        failedSeq: entry.seq,
        reason: "entryHash HMAC verification failed",
      };
    }

    if (isRotationAction) {
      const prevKeyVer = entry.rotationPrevKeyVersion!;
      if (ring.has(prevKeyVer)) {
        const expectedOld = await computeAuditEntryHashForVersion(ring, {
          keyVersion: prevKeyVer,
          prevHash: entry.prevHash,
          entry,
          metadataJson: entry.metadataJson,
          rotationFromKeyVersion: prevKeyVer,
        });
        if (
          !timingSafeEqualBytes(
            utf8Encode(expectedOld.entryHash),
            utf8Encode(entry.rotationPrevMac!)
          )
        ) {
          return {
            valid: false,
            failedSeq: entry.seq,
            reason: "rotationPrevMac HMAC verification failed",
          };
        }
      } else if (requireRotationPrev) {
        return {
          valid: false,
          failedSeq: entry.seq,
          reason: `Rotation previous key version v${prevKeyVer} not loaded in KeyRing`,
        };
      }
    }

    currentKeyVersion = entry.keyVersion;
    expectedPrevHash = entry.entryHash;
    expectedSeq += 1;
    lastEntry = entry;
  }

  const expectedFinalKeyVersion = options?.expectedFinalKeyVersion ?? ring.activeVersion;
  if (currentKeyVersion !== expectedFinalKeyVersion) {
    return {
      valid: false,
      failedSeq: lastEntry!.seq,
      reason: `Audit chain ends on key version v${currentKeyVersion}, expected v${expectedFinalKeyVersion}`,
    };
  }

  if (options?.expectedHeadSeq !== undefined && lastEntry!.seq !== options.expectedHeadSeq) {
    return {
      valid: false,
      failedSeq: lastEntry!.seq,
      reason: `Audit chain ends at seq ${lastEntry!.seq}, expected ${options.expectedHeadSeq}`,
    };
  }

  if (options?.expectedHeadHash !== undefined) {
    if (
      !HEX64_RE.test(options.expectedHeadHash) ||
      !timingSafeEqualBytes(utf8Encode(lastEntry!.entryHash), utf8Encode(options.expectedHeadHash))
    ) {
      return {
        valid: false,
        failedSeq: lastEntry!.seq,
        reason: "Audit chain final entryHash does not match expectedHeadHash",
      };
    }
  }

  return { valid: true };
}
