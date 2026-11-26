import {
  concatBytes,
  decodeStrictBase64,
  encodeBase64,
  randomBytes,
  utf8Decode,
  utf8Encode,
} from "./encoding";
import { CryptoAuthError, CryptoError, CryptoFormatError } from "./errors";
import { assertSqlIdentifier, assertValidKeyVersion, MAX_KEY_VERSION, type KeyRing } from "./keys";

export const FIELD_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const FIELD_FORMAT_RE = /^f1\.k([1-9][0-9]*):([A-Za-z0-9+/]+={0,2})$/;
const CANONICAL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export interface FieldContext {
  table: string;
  column: string;
  rowId: string;
}

export interface EncryptFieldInput extends FieldContext {
  plaintext: string;
}

export interface DecryptFieldInput extends FieldContext {
  ciphertext: string;
}

export function buildFieldAad(ctx: FieldContext): Uint8Array<ArrayBuffer> {
  assertSqlIdentifier(ctx.table, "table");
  assertSqlIdentifier(ctx.column, "column");
  if (!CANONICAL_UUID_RE.test(ctx.rowId)) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      "Field rowId must be a lowercase canonical UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"
    );
  }
  return utf8Encode(`f1|${ctx.table}.${ctx.column}|row:${ctx.rowId}`);
}

export function parseFieldKeyVersion(ciphertext: string): number {
  const match = FIELD_FORMAT_RE.exec(ciphertext);
  if (!match) {
    throw new CryptoFormatError("Invalid encrypted field format");
  }
  const version = Number.parseInt(match[1]!, 10);
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new CryptoFormatError("Invalid key version in encrypted field");
  }
  return version;
}

export async function encryptFieldCore(
  ring: KeyRing,
  input: EncryptFieldInput,
  version: number,
  nonce: Uint8Array<ArrayBuffer>
): Promise<string> {
  assertValidKeyVersion(version);
  if (nonce.byteLength !== FIELD_NONCE_BYTES) {
    throw new CryptoFormatError(`Field nonce must be ${FIELD_NONCE_BYTES} bytes`);
  }
  const material = ring.get(version);
  const key = await material.getFieldKey(input.table, input.column);
  const aad = buildFieldAad(input);
  const plaintextBytes = utf8Encode(input.plaintext);

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    key,
    plaintextBytes
  );
  const payload = concatBytes(nonce, new Uint8Array(encrypted));
  return `f1.k${version}:${encodeBase64(payload)}`;
}

/**
 * Encrypts a sensitive database column using `ring.activeVersion` and a fresh random 96-bit nonce.
 */
export async function encryptField(ring: KeyRing, input: EncryptFieldInput): Promise<string> {
  return encryptFieldCore(ring, input, ring.activeVersion, randomBytes(FIELD_NONCE_BYTES));
}

export async function decryptField(ring: KeyRing, input: DecryptFieldInput): Promise<string> {
  const match = FIELD_FORMAT_RE.exec(input.ciphertext);
  if (!match) {
    throw new CryptoFormatError("Invalid encrypted field format");
  }
  const version = Number.parseInt(match[1]!, 10);
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new CryptoFormatError("Invalid key version in encrypted field");
  }
  const payload = decodeStrictBase64(match[2]!);
  if (payload.byteLength < FIELD_NONCE_BYTES + GCM_TAG_BYTES) {
    throw new CryptoFormatError("Encrypted field payload is truncated");
  }

  const material = ring.get(version);
  const key = await material.getFieldKey(input.table, input.column);
  const aad = buildFieldAad(input);
  const nonce = payload.subarray(0, FIELD_NONCE_BYTES);
  const body = payload.subarray(FIELD_NONCE_BYTES);

  let plaintextBuf: ArrayBuffer;
  try {
    plaintextBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      body
    );
  } catch (err) {
    throw new CryptoAuthError("Field decryption authentication failed", { cause: err });
  }
  return utf8Decode(new Uint8Array(plaintextBuf));
}

/**
 * Re-encrypts an existing field ciphertext strictly to `ring.activeVersion` with a fresh 96-bit nonce.
 */
export async function reencryptField(ring: KeyRing, input: DecryptFieldInput): Promise<string> {
  const plaintext = await decryptField(ring, input);
  return encryptField(ring, {
    table: input.table,
    column: input.column,
    rowId: input.rowId,
    plaintext,
  });
}
