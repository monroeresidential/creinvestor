import {
  decodeStrictBase64,
  encodeHex,
  timingSafeEqualBytes,
  utf8Encode,
} from "./encoding";
import { CryptoError, CryptoKeyError } from "./errors";

export const MASTER_KEY_BYTES = 32;
export const MIN_SECRET_TOKEN_BYTES = 32;
export const MAX_KEY_VERSION = 0x7fffffff; // 2^31 - 1

export const HKDF_SALT_STRING = "creinvestor-hkdf-v1";
const KEY_FINGERPRINT_MESSAGE_STRING = "creinvestor-key-check-v1";

export const HKDF_INFO = Object.freeze({
  KEY_FINGERPRINT: "creinvestor/v1/key-fingerprint",
  KEK: "creinvestor/v1/kek",
  DOC_META_MAC: "creinvestor/v1/doc-meta-mac",
  AUDIT_CHAIN: "creinvestor/v1/audit-chain",
  field: (table: string, column: string): string => {
    assertSqlIdentifier(table, "table");
    assertSqlIdentifier(column, "column");
    return `creinvestor/v1/field/${table}.${column}`;
  },
});

const SQL_IDENT_RE = /^[a-z][a-z0-9_]*$/;

export function assertValidKeyVersion(version: number, label = "keyVersion"): void {
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new CryptoKeyError(
      "INVALID_KEY",
      `${label} must be an integer in [1, ${MAX_KEY_VERSION}] (got ${version})`
    );
  }
}

export function assertSqlIdentifier(value: string, label: string): void {
  if (!SQL_IDENT_RE.test(value)) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      `Invalid ${label} identifier: must match ${SQL_IDENT_RE.source}`
    );
  }
}

function isAllPrintableAscii(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i]!;
    if (b < 0x20 || b > 0x7e) {
      return false;
    }
  }
  return true;
}

function assertHighEntropyBytes(bytes: Uint8Array, label: string): void {
  const unique = new Set<number>();
  for (let i = 0; i < bytes.byteLength; i++) {
    unique.add(bytes[i]!);
  }
  if (unique.size < 8) {
    throw new CryptoKeyError(
      "INVALID_KEY",
      `${label} has insufficient byte diversity (generate with \`openssl rand -base64 32\`)`
    );
  }
  // Rejects base64-encoded human passphrases; a uniform random 32B key hits this with prob ~10^-14.
  if (isAllPrintableAscii(bytes)) {
    throw new CryptoKeyError(
      "INVALID_KEY",
      `${label} appears to be printable ASCII rather than random bytes (generate with \`openssl rand -base64 32\`)`
    );
  }
}

export function decodeAndValidateMasterKey(
  keyBase64: string,
  label = "ENCRYPTION_MASTER_KEY"
): Uint8Array<ArrayBuffer> {
  if (typeof keyBase64 !== "string" || keyBase64.trim() !== keyBase64 || keyBase64.length === 0) {
    throw new CryptoKeyError("INVALID_KEY", `${label} is missing or has surrounding whitespace`);
  }
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = decodeStrictBase64(keyBase64);
  } catch {
    throw new CryptoKeyError("INVALID_KEY", `${label} must be valid canonical base64`);
  }
  if (bytes.byteLength !== MASTER_KEY_BYTES) {
    throw new CryptoKeyError(
      "INVALID_KEY",
      `${label} must decode to exactly ${MASTER_KEY_BYTES} bytes (got ${bytes.byteLength})`
    );
  }
  assertHighEntropyBytes(bytes, label);
  return bytes;
}

export function decodeAndValidateSecretToken(
  tokenBase64: string,
  label = "SETUP_TOKEN",
  minBytes = MIN_SECRET_TOKEN_BYTES
): Uint8Array<ArrayBuffer> {
  if (
    typeof tokenBase64 !== "string" ||
    tokenBase64.trim() !== tokenBase64 ||
    tokenBase64.length === 0
  ) {
    throw new CryptoKeyError("INVALID_KEY", `${label} is missing or has surrounding whitespace`);
  }
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = decodeStrictBase64(tokenBase64);
  } catch {
    throw new CryptoKeyError("INVALID_KEY", `${label} must be valid canonical base64`);
  }
  if (bytes.byteLength < minBytes) {
    throw new CryptoKeyError(
      "INVALID_KEY",
      `${label} must decode to at least ${minBytes} bytes (got ${bytes.byteLength})`
    );
  }
  assertHighEntropyBytes(bytes, label);
  return bytes;
}

async function importHkdfBaseKey(rawBytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", rawBytes, "HKDF", false, ["deriveKey"]);
}

async function deriveAesGcmKey(baseKey: CryptoKey, info: string): Promise<CryptoKey> {
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: utf8Encode(HKDF_SALT_STRING),
      info: utf8Encode(info),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function deriveHmacKey(baseKey: CryptoKey, info: string): Promise<CryptoKey> {
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: utf8Encode(HKDF_SALT_STRING),
      info: utf8Encode(info),
    },
    baseKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"]
  );
}

export async function computeKeyFingerprintFromBytes(
  rawBytes: Uint8Array<ArrayBuffer>
): Promise<string> {
  if (rawBytes.byteLength !== MASTER_KEY_BYTES) {
    throw new CryptoKeyError(
      "INVALID_KEY",
      `Master key must be ${MASTER_KEY_BYTES} bytes (got ${rawBytes.byteLength})`
    );
  }
  const baseKey = await importHkdfBaseKey(rawBytes);
  const fpKey = await deriveHmacKey(baseKey, HKDF_INFO.KEY_FINGERPRINT);
  const mac = await crypto.subtle.sign("HMAC", fpKey, utf8Encode(KEY_FINGERPRINT_MESSAGE_STRING));
  return encodeHex(new Uint8Array(mac));
}

export async function computeKeyFingerprint(keyBase64: string): Promise<string> {
  const rawBytes = decodeAndValidateMasterKey(keyBase64);
  return computeKeyFingerprintFromBytes(rawBytes);
}

export async function verifyKeyFingerprint(
  keyBase64: string,
  expectedFingerprintHex: string
): Promise<boolean> {
  try {
    const actual = await computeKeyFingerprint(keyBase64);
    return timingSafeEqualBytes(utf8Encode(actual), utf8Encode(expectedFingerprintHex));
  } catch {
    return false;
  }
}

export class KeyMaterial {
  readonly version: number;
  readonly fingerprint: string;
  private readonly baseKey: CryptoKey;
  private readonly kekKey: CryptoKey;
  private readonly docMetaMacKey: CryptoKey;
  private readonly auditChainKey: CryptoKey;
  private readonly fieldKeyCache = new Map<string, Promise<CryptoKey>>();

  private constructor(
    version: number,
    fingerprint: string,
    baseKey: CryptoKey,
    kekKey: CryptoKey,
    docMetaMacKey: CryptoKey,
    auditChainKey: CryptoKey
  ) {
    this.version = version;
    this.fingerprint = fingerprint;
    this.baseKey = baseKey;
    this.kekKey = kekKey;
    this.docMetaMacKey = docMetaMacKey;
    this.auditChainKey = auditChainKey;
  }

  static async fromBase64(version: number, keyBase64: string): Promise<KeyMaterial> {
    assertValidKeyVersion(version);
    const rawBytes = decodeAndValidateMasterKey(keyBase64, `ENCRYPTION_MASTER_KEY(v${version})`);
    const baseKey = await importHkdfBaseKey(rawBytes);
    const [fpKey, kekKey, docMetaMacKey, auditChainKey] = await Promise.all([
      deriveHmacKey(baseKey, HKDF_INFO.KEY_FINGERPRINT),
      deriveAesGcmKey(baseKey, HKDF_INFO.KEK),
      deriveHmacKey(baseKey, HKDF_INFO.DOC_META_MAC),
      deriveHmacKey(baseKey, HKDF_INFO.AUDIT_CHAIN),
    ]);
    const mac = await crypto.subtle.sign("HMAC", fpKey, utf8Encode(KEY_FINGERPRINT_MESSAGE_STRING));
    const fingerprint = encodeHex(new Uint8Array(mac));
    rawBytes.fill(0);
    return new KeyMaterial(version, fingerprint, baseKey, kekKey, docMetaMacKey, auditChainKey);
  }

  getKekKey(): CryptoKey {
    return this.kekKey;
  }

  getDocMetaMacKey(): CryptoKey {
    return this.docMetaMacKey;
  }

  getAuditChainKey(): CryptoKey {
    return this.auditChainKey;
  }

  getFieldKey(table: string, column: string): Promise<CryptoKey> {
    const info = HKDF_INFO.field(table, column);
    let cached = this.fieldKeyCache.get(info);
    if (!cached) {
      cached = deriveAesGcmKey(this.baseKey, info);
      this.fieldKeyCache.set(info, cached);
    }
    return cached;
  }
}

export interface KeyRingEntryInput {
  version: number;
  keyBase64: string;
  expectedFingerprint?: string;
}

export class KeyRing {
  readonly activeVersion: number;
  private readonly keys: ReadonlyMap<number, KeyMaterial>;

  private constructor(activeVersion: number, keys: Map<number, KeyMaterial>) {
    this.activeVersion = activeVersion;
    this.keys = keys;
  }

  static async create(options: {
    activeVersion: number;
    entries: KeyRingEntryInput[];
  }): Promise<KeyRing> {
    assertValidKeyVersion(options.activeVersion, "activeVersion");
    if (options.entries.length === 0) {
      throw new CryptoKeyError("INVALID_KEY", "KeyRing requires at least one key entry");
    }

    const map = new Map<number, KeyMaterial>();
    const seenFingerprints = new Map<string, number>();

    for (const entry of options.entries) {
      assertValidKeyVersion(entry.version);
      if (map.has(entry.version)) {
        throw new CryptoKeyError("INVALID_KEY", `Duplicate key version ${entry.version} in KeyRing`);
      }
      const material = await KeyMaterial.fromBase64(entry.version, entry.keyBase64);

      if (entry.expectedFingerprint !== undefined) {
        if (
          !timingSafeEqualBytes(
            utf8Encode(material.fingerprint),
            utf8Encode(entry.expectedFingerprint)
          )
        ) {
          throw new CryptoKeyError(
            "INVALID_KEY",
            `Key version v${entry.version} does not match expected fingerprint`
          );
        }
      }

      const priorVersion = seenFingerprints.get(material.fingerprint);
      if (priorVersion !== undefined) {
        throw new CryptoKeyError(
          "INVALID_KEY",
          `Key version v${entry.version} reuses the same key material as v${priorVersion}`
        );
      }
      seenFingerprints.set(material.fingerprint, entry.version);
      map.set(entry.version, material);
    }

    if (!map.has(options.activeVersion)) {
      throw new CryptoKeyError(
        "UNKNOWN_KEY_VERSION",
        `Active key version ${options.activeVersion} is not present in KeyRing`
      );
    }

    return new KeyRing(options.activeVersion, map);
  }

  get(version: number): KeyMaterial {
    assertValidKeyVersion(version);
    const material = this.keys.get(version);
    if (!material) {
      throw new CryptoKeyError("UNKNOWN_KEY_VERSION", `Key version v${version} is not loaded in KeyRing`);
    }
    return material;
  }

  has(version: number): boolean {
    if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
      return false;
    }
    return this.keys.has(version);
  }

  active(): KeyMaterial {
    return this.get(this.activeVersion);
  }

  versions(): number[] {
    return [...this.keys.keys()].sort((a, b) => a - b);
  }
}
