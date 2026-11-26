import {
  concatBytes,
  decodeStrictBase64,
  encodeBase64,
  encodeHex,
  randomBytes,
  readUint32BE,
  timingSafeEqualBytes,
  utf8Encode,
  writeUint32BE,
} from "./encoding";
import {
  CryptoAuthError,
  CryptoError,
  CryptoFormatError,
  CryptoSizeMismatchError,
} from "./errors";
import { assertValidKeyVersion, MAX_KEY_VERSION, type KeyRing } from "./keys";

export const DOC_MAGIC_ASCII = "CREE";
export const DOC_FORMAT_VERSION = 0x01;
export const DOC_HEADER_SIZE = 17; // 4B magic + 1B version + 4B chunkSize + 8B noncePrefix
export const DOC_NONCE_PREFIX_BYTES = 8;
export const DOC_DEK_BYTES = 32;
export const DOC_WRAP_NONCE_BYTES = 12;
export const DOC_GCM_TAG_BYTES = 16;

export const MIN_DOC_CHUNK_SIZE = 64 * 1024; // 64 KiB
export const DEFAULT_DOC_CHUNK_SIZE = 1024 * 1024; // 1 MiB
export const MAX_DOC_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
export const MAX_DOC_PLAINTEXT_SIZE = 50 * 1024 * 1024; // 50 MiB

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const WRAPPED_DEK_RE = /^w1\.k([1-9][0-9]*):([A-Za-z0-9+/]+={0,2})$/;
const META_MAC_RE = /^m1\.k([1-9][0-9]*):([0-9a-f]{64})$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const NO_DELIM_RE = /^[^|\r\n]*$/;

export function getDocMagicBytes(): Uint8Array<ArrayBuffer> {
  return utf8Encode(DOC_MAGIC_ASCII);
}

export function assertValidDocId(docId: string): void {
  if (!UUID_RE.test(docId)) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      "docId must be a lowercase canonical UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"
    );
  }
}

export function assertValidChunkSize(chunkSize: number): void {
  if (
    !Number.isInteger(chunkSize) ||
    chunkSize < MIN_DOC_CHUNK_SIZE ||
    chunkSize > MAX_DOC_CHUNK_SIZE
  ) {
    throw new CryptoFormatError(
      `chunkSize must be an integer between ${MIN_DOC_CHUNK_SIZE} and ${MAX_DOC_CHUNK_SIZE} bytes (got ${chunkSize})`
    );
  }
}

export function calculateEncryptedDocumentSize(
  plaintextLength: number,
  chunkSize = DEFAULT_DOC_CHUNK_SIZE
): { chunkCount: number; encryptedLength: number } {
  assertValidChunkSize(chunkSize);
  if (
    !Number.isInteger(plaintextLength) ||
    plaintextLength < 0 ||
    plaintextLength > MAX_DOC_PLAINTEXT_SIZE
  ) {
    throw new CryptoSizeMismatchError(
      `Plaintext length must be an integer in [0, ${MAX_DOC_PLAINTEXT_SIZE}] (got ${plaintextLength})`
    );
  }
  const chunkCount = Math.max(1, Math.ceil(plaintextLength / chunkSize));
  const encryptedLength = DOC_HEADER_SIZE + plaintextLength + chunkCount * DOC_GCM_TAG_BYTES;
  return { chunkCount, encryptedLength };
}

export function buildChunkNonce(
  noncePrefix: Uint8Array,
  chunkIndex: number
): Uint8Array<ArrayBuffer> {
  if (noncePrefix.byteLength !== DOC_NONCE_PREFIX_BYTES) {
    throw new CryptoFormatError(`noncePrefix must be ${DOC_NONCE_PREFIX_BYTES} bytes`);
  }
  const counterBytes = writeUint32BE(chunkIndex);
  return concatBytes(noncePrefix, counterBytes);
}

export function buildChunkAad(
  docId: string,
  chunkSize: number,
  chunkIndex: number,
  isFinal: boolean
): Uint8Array<ArrayBuffer> {
  assertValidDocId(docId);
  assertValidChunkSize(chunkSize);
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new CryptoFormatError(`Invalid chunkIndex: ${chunkIndex}`);
  }
  return utf8Encode(`v1|doc:${docId}|cs:${chunkSize}|chunk:${chunkIndex}|final:${isFinal ? 1 : 0}`);
}

export function buildDocumentHeader(
  chunkSize: number,
  noncePrefix: Uint8Array
): Uint8Array<ArrayBuffer> {
  assertValidChunkSize(chunkSize);
  if (noncePrefix.byteLength !== DOC_NONCE_PREFIX_BYTES) {
    throw new CryptoFormatError(`noncePrefix must be ${DOC_NONCE_PREFIX_BYTES} bytes`);
  }
  return concatBytes(
    getDocMagicBytes(),
    new Uint8Array([DOC_FORMAT_VERSION]),
    writeUint32BE(chunkSize),
    noncePrefix
  );
}

export function parseDocumentHeader(header: Uint8Array): {
  version: number;
  chunkSize: number;
  noncePrefix: Uint8Array<ArrayBuffer>;
} {
  if (header.byteLength !== DOC_HEADER_SIZE) {
    throw new CryptoFormatError(`Expected ${DOC_HEADER_SIZE}-byte document header`);
  }
  const expectedMagic = getDocMagicBytes();
  for (let i = 0; i < expectedMagic.byteLength; i++) {
    if (header[i] !== expectedMagic[i]) {
      throw new CryptoFormatError("Invalid document container magic bytes");
    }
  }
  const version = header[4]!;
  if (version !== DOC_FORMAT_VERSION) {
    throw new CryptoFormatError(`Unsupported document container version: ${version}`);
  }
  const chunkSize = readUint32BE(header, 5);
  assertValidChunkSize(chunkSize);
  const noncePrefix = new Uint8Array(new ArrayBuffer(DOC_NONCE_PREFIX_BYTES));
  noncePrefix.set(header.subarray(9, 17));
  return { version, chunkSize, noncePrefix };
}

export function generateDocumentDek(): Uint8Array<ArrayBuffer> {
  return randomBytes(DOC_DEK_BYTES);
}

function buildDekWrapAad(docId: string, keyVersion: number): Uint8Array<ArrayBuffer> {
  assertValidDocId(docId);
  assertValidKeyVersion(keyVersion);
  return utf8Encode(`v1|dek|doc:${docId}|kv:${keyVersion}`);
}

export async function wrapDocumentDekCore(
  ring: KeyRing,
  input: { docId: string; dekRaw: Uint8Array<ArrayBuffer> },
  version: number,
  nonce: Uint8Array<ArrayBuffer>
): Promise<string> {
  assertValidDocId(input.docId);
  assertValidKeyVersion(version);
  if (input.dekRaw.byteLength !== DOC_DEK_BYTES) {
    throw new CryptoError("INVALID_PARAMETER", `DEK must be ${DOC_DEK_BYTES} bytes`);
  }
  if (nonce.byteLength !== DOC_WRAP_NONCE_BYTES) {
    throw new CryptoFormatError(`DEK wrap nonce must be ${DOC_WRAP_NONCE_BYTES} bytes`);
  }
  const kek = ring.get(version).getKekKey();
  const aad = buildDekWrapAad(input.docId, version);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    kek,
    input.dekRaw
  );
  return `w1.k${version}:${encodeBase64(concatBytes(nonce, new Uint8Array(encrypted)))}`;
}

/**
 * Wraps a 32-byte DEK strictly under `ring.activeVersion` with a fresh random 96-bit nonce.
 */
export async function wrapDocumentDek(
  ring: KeyRing,
  input: { docId: string; dekRaw: Uint8Array<ArrayBuffer> }
): Promise<string> {
  return wrapDocumentDekCore(ring, input, ring.activeVersion, randomBytes(DOC_WRAP_NONCE_BYTES));
}

export function parseWrappedDekKeyVersion(wrappedDek: string): number {
  const match = WRAPPED_DEK_RE.exec(wrappedDek);
  if (!match) {
    throw new CryptoFormatError("Invalid wrapped DEK format");
  }
  const version = Number.parseInt(match[1]!, 10);
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new CryptoFormatError("Invalid key version in wrapped DEK");
  }
  return version;
}

export async function unwrapDocumentDek(
  ring: KeyRing,
  input: { docId: string; wrappedDek: string }
): Promise<Uint8Array<ArrayBuffer>> {
  assertValidDocId(input.docId);
  const match = WRAPPED_DEK_RE.exec(input.wrappedDek);
  if (!match) {
    throw new CryptoFormatError("Invalid wrapped DEK format");
  }
  const version = Number.parseInt(match[1]!, 10);
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new CryptoFormatError("Invalid key version in wrapped DEK");
  }
  const payload = decodeStrictBase64(match[2]!);
  if (payload.byteLength !== DOC_WRAP_NONCE_BYTES + DOC_DEK_BYTES + DOC_GCM_TAG_BYTES) {
    throw new CryptoFormatError("Invalid wrapped DEK payload length");
  }
  const kek = ring.get(version).getKekKey();
  const aad = buildDekWrapAad(input.docId, version);
  const nonce = payload.subarray(0, DOC_WRAP_NONCE_BYTES);
  const body = payload.subarray(DOC_WRAP_NONCE_BYTES);

  try {
    const raw = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      kek,
      body
    );
    const out = new Uint8Array(new ArrayBuffer(raw.byteLength));
    out.set(new Uint8Array(raw));
    if (out.byteLength !== DOC_DEK_BYTES) {
      throw new CryptoFormatError("Unwrapped DEK length mismatch");
    }
    return out;
  } catch (err) {
    if (err instanceof CryptoFormatError) throw err;
    throw new CryptoAuthError("Wrapped DEK authentication failed", { cause: err });
  }
}

/**
 * Re-wraps an existing DEK strictly to `ring.activeVersion` with a fresh random 96-bit nonce.
 */
export async function rewrapDocumentDek(
  ring: KeyRing,
  input: { docId: string; wrappedDek: string }
): Promise<string> {
  const dekRaw = await unwrapDocumentDek(ring, {
    docId: input.docId,
    wrappedDek: input.wrappedDek,
  });
  try {
    return await wrapDocumentDek(ring, {
      docId: input.docId,
      dekRaw,
    });
  } finally {
    dekRaw.fill(0);
  }
}

export interface DocumentMetaMacInput {
  docId: string;
  profileId: string | null;
  category: string;
  r2Key: string;
  wrappedDek: string;
}

function encodeNullableField(value: string | null, name: string): string {
  if (value === null) {
    return "~";
  }
  if (!NO_DELIM_RE.test(value)) {
    throw new CryptoError(
      "INVALID_PARAMETER",
      `Document metadata field ${name} contains forbidden delimiter`
    );
  }
  return `s:${value}`;
}

function canonicalDocumentMeta(input: DocumentMetaMacInput): Uint8Array<ArrayBuffer> {
  assertValidDocId(input.docId);
  for (const [name, value] of [
    ["category", input.category],
    ["r2Key", input.r2Key],
    ["wrappedDek", input.wrappedDek],
  ] as const) {
    if (!NO_DELIM_RE.test(value)) {
      throw new CryptoError(
        "INVALID_PARAMETER",
        `Document metadata field ${name} contains forbidden delimiter`
      );
    }
  }
  const encodedProfile = encodeNullableField(input.profileId, "profileId");
  return utf8Encode(
    `v1|doc-meta|doc:${input.docId}|profile:${encodedProfile}|cat:${input.category}|r2:${input.r2Key}|dek:${input.wrappedDek}`
  );
}

async function computeDocumentMetaMacForVersion(
  ring: KeyRing,
  input: DocumentMetaMacInput,
  version: number
): Promise<string> {
  assertValidKeyVersion(version);
  const macKey = ring.get(version).getDocMetaMacKey();
  const sig = await crypto.subtle.sign("HMAC", macKey, canonicalDocumentMeta(input));
  return `m1.k${version}:${encodeHex(new Uint8Array(sig))}`;
}

/**
 * Computes a metadata integrity MAC strictly under `ring.activeVersion`.
 */
export async function computeDocumentMetaMac(
  ring: KeyRing,
  input: DocumentMetaMacInput
): Promise<string> {
  return computeDocumentMetaMacForVersion(ring, input, ring.activeVersion);
}

export async function verifyDocumentMetaMac(
  ring: KeyRing,
  input: DocumentMetaMacInput & { mac: string }
): Promise<boolean> {
  const match = META_MAC_RE.exec(input.mac);
  if (!match) {
    return false;
  }
  const version = Number.parseInt(match[1]!, 10);
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    return false;
  }
  if (!ring.has(version)) {
    return false;
  }
  const expected = await computeDocumentMetaMacForVersion(ring, input, version);
  return timingSafeEqualBytes(utf8Encode(expected), utf8Encode(input.mac));
}

async function importDekAesGcm(dekRaw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (dekRaw.byteLength !== DOC_DEK_BYTES) {
    throw new CryptoError("INVALID_PARAMETER", `DEK must be ${DOC_DEK_BYTES} bytes`);
  }
  return crypto.subtle.importKey("raw", dekRaw, { name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function createSha256DigestStream(): {
  write: (chunk: Uint8Array<ArrayBuffer>) => Promise<void>;
  finalizeHex: () => Promise<string>;
} {
  const DigestStreamCtor = (crypto as unknown as {
    DigestStream?: new (algorithm: string) => WritableStream<Uint8Array> & {
      digest: Promise<ArrayBuffer>;
    };
  }).DigestStream;

  if (typeof DigestStreamCtor === "function") {
    const ds = new DigestStreamCtor("SHA-256");
    const writer = ds.getWriter();
    return {
      write: (chunk) => writer.write(chunk),
      finalizeHex: async () => {
        await writer.close();
        const buf = await ds.digest;
        return encodeHex(new Uint8Array(buf));
      },
    };
  }

  const parts: Uint8Array[] = [];
  return {
    write: async (chunk) => {
      parts.push(chunk.slice());
    },
    finalizeHex: async () => {
      const digest = await crypto.subtle.digest("SHA-256", concatBytes(...parts));
      return encodeHex(new Uint8Array(digest));
    },
  };
}

class ByteQueue {
  private chunks: Uint8Array[] = [];
  private totalLength = 0;

  get length(): number {
    return this.totalLength;
  }

  push(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    this.chunks.push(chunk);
    this.totalLength += chunk.byteLength;
  }

  shift(count: number): Uint8Array<ArrayBuffer> {
    if (count > this.totalLength) {
      throw new CryptoFormatError("ByteQueue underflow");
    }
    const out = new Uint8Array(new ArrayBuffer(count));
    let offset = 0;
    while (offset < count) {
      const head = this.chunks[0]!;
      const needed = count - offset;
      if (head.byteLength <= needed) {
        out.set(head, offset);
        offset += head.byteLength;
        this.chunks.shift();
      } else {
        out.set(head.subarray(0, needed), offset);
        this.chunks[0] = head.subarray(needed);
        offset += needed;
      }
    }
    this.totalLength -= count;
    return out;
  }
}

export interface EncryptDocumentStreamInput {
  docId: string;
  declaredPlaintextLength: number;
  dekRaw: Uint8Array<ArrayBuffer>;
  chunkSize?: number;
}

export interface EncryptDocumentStreamResult {
  ciphertextStream: ReadableStream<Uint8Array>;
  encryptedLength: number;
  chunkCount: number;
  /**
   * Resolves after `ciphertextStream` finishes consuming all plaintext bytes.
   * Always consume `ciphertextStream` concurrently with `digestPromise` (e.g., `Promise.all([r2.put(..., ciphertextStream), digestPromise])`);
   * awaiting `digestPromise` before reading `ciphertextStream` will deadlock.
   */
  digestPromise: Promise<{
    ciphertextSha256Hex: string;
    actualPlaintextLength: number;
  }>;
}

export function encryptDocumentStreamCore(
  plaintextStream: ReadableStream<Uint8Array>,
  input: EncryptDocumentStreamInput,
  noncePrefix: Uint8Array<ArrayBuffer>
): EncryptDocumentStreamResult {
  assertValidDocId(input.docId);
  if (!(input.dekRaw instanceof Uint8Array) || input.dekRaw.byteLength !== DOC_DEK_BYTES) {
    throw new CryptoError("INVALID_PARAMETER", `DEK must be ${DOC_DEK_BYTES} bytes`);
  }
  const chunkSize = input.chunkSize ?? DEFAULT_DOC_CHUNK_SIZE;
  const { chunkCount, encryptedLength } = calculateEncryptedDocumentSize(
    input.declaredPlaintextLength,
    chunkSize
  );
  if (noncePrefix.byteLength !== DOC_NONCE_PREFIX_BYTES) {
    throw new CryptoFormatError(`noncePrefix must be ${DOC_NONCE_PREFIX_BYTES} bytes`);
  }

  // Copy DEK synchronously so caller may safely zero their buffer after calling encryptDocumentStream.
  const dekCopy = new Uint8Array(new ArrayBuffer(DOC_DEK_BYTES));
  dekCopy.set(input.dekRaw);

  const fixedStream = new FixedLengthStream(encryptedLength);
  const writer = fixedStream.writable.getWriter();

  const digestPromise = (async () => {
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const queue = new ByteQueue();
    let actualPlaintextLength = 0;
    let chunkIndex = 0;
    let eof = false;

    try {
      reader = plaintextStream.getReader();
      const digest = createSha256DigestStream();
      const dekKey = await importDekAesGcm(dekCopy);
      dekCopy.fill(0);

      const header = buildDocumentHeader(chunkSize, noncePrefix);
      await writer.write(header);
      await digest.write(header);

      const writeEncryptedChunk = async (
        plainChunk: Uint8Array<ArrayBuffer>,
        isFinal: boolean
      ) => {
        const nonce = buildChunkNonce(noncePrefix, chunkIndex);
        const aad = buildChunkAad(input.docId, chunkSize, chunkIndex, isFinal);
        const cipherBuf = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
          dekKey,
          plainChunk
        );
        const cipherBytes = new Uint8Array(new ArrayBuffer(cipherBuf.byteLength));
        cipherBytes.set(new Uint8Array(cipherBuf));
        await writer.write(cipherBytes);
        await digest.write(cipherBytes);
        chunkIndex += 1;
      };

      while (true) {
        while (!eof && queue.length <= chunkSize) {
          const { done, value } = await reader.read();
          if (done) {
            eof = true;
            break;
          }
          if (value !== undefined) {
            if (!(value instanceof Uint8Array)) {
              throw new CryptoFormatError("Plaintext stream chunks must be Uint8Array instances");
            }
            if (value.byteLength > 0) {
              actualPlaintextLength += value.byteLength;
              if (actualPlaintextLength > input.declaredPlaintextLength) {
                throw new CryptoSizeMismatchError(
                  `Received more plaintext bytes than declared (${actualPlaintextLength} > ${input.declaredPlaintextLength})`
                );
              }
              // Copy incoming chunk so sources that reuse buffers cannot corrupt queued plaintext.
              const copy = new Uint8Array(new ArrayBuffer(value.byteLength));
              copy.set(value);
              queue.push(copy);
            }
          }
        }

        if (queue.length > chunkSize) {
          const plainChunk = queue.shift(chunkSize);
          await writeEncryptedChunk(plainChunk, false);
          continue;
        }

        if (actualPlaintextLength !== input.declaredPlaintextLength) {
          throw new CryptoSizeMismatchError(
            `Plaintext byte count mismatch: expected ${input.declaredPlaintextLength}, received ${actualPlaintextLength}`
          );
        }

        const finalChunk = queue.shift(queue.length);
        await writeEncryptedChunk(finalChunk, true);
        break;
      }

      if (chunkIndex !== chunkCount) {
        throw new CryptoSizeMismatchError(
          `Internal chunk count mismatch: expected ${chunkCount}, wrote ${chunkIndex}`
        );
      }

      await writer.close();
      const ciphertextSha256Hex = await digest.finalizeHex();
      return { ciphertextSha256Hex, actualPlaintextLength };
    } catch (err) {
      dekCopy.fill(0);
      await writer.abort(err).catch(() => {});
      await reader?.cancel(err).catch(() => {});
      throw err;
    } finally {
      dekCopy.fill(0);
      reader?.releaseLock();
    }
  })();

  // Prevent unhandled rejection noise if the consumer fails before awaiting digestPromise.
  digestPromise.catch(() => {});

  return {
    ciphertextStream: fixedStream.readable,
    encryptedLength,
    chunkCount,
    digestPromise,
  };
}

export function encryptDocumentStream(
  plaintextStream: ReadableStream<Uint8Array>,
  input: EncryptDocumentStreamInput
): EncryptDocumentStreamResult {
  return encryptDocumentStreamCore(plaintextStream, input, randomBytes(DOC_NONCE_PREFIX_BYTES));
}

/**
 * High-level single-use document encryptor: generates a brand-new 256-bit DEK and 64-bit nonce prefix
 * internally, wraps the DEK under `ring.activeVersion`, zeroes the raw DEK, and streams into FixedLengthStream.
 */
export async function encryptDocumentForStorage(
  ring: KeyRing,
  plaintextStream: ReadableStream<Uint8Array>,
  input: {
    docId: string;
    declaredPlaintextLength: number;
    chunkSize?: number;
  }
): Promise<EncryptDocumentStreamResult & { wrappedDek: string }> {
  const dekRaw = generateDocumentDek();
  try {
    const wrappedDek = await wrapDocumentDek(ring, { docId: input.docId, dekRaw });
    const result = encryptDocumentStream(plaintextStream, {
      docId: input.docId,
      declaredPlaintextLength: input.declaredPlaintextLength,
      dekRaw,
      chunkSize: input.chunkSize,
    });
    return { ...result, wrappedDek };
  } finally {
    dekRaw.fill(0);
  }
}

export interface DecryptDocumentStreamInput {
  docId: string;
  dekRaw: Uint8Array<ArrayBuffer>;
  expectedCiphertextSha256Hex?: string;
}

export function decryptDocumentStream(
  ciphertextStream: ReadableStream<Uint8Array>,
  input: DecryptDocumentStreamInput
): ReadableStream<Uint8Array> {
  assertValidDocId(input.docId);
  if (!(input.dekRaw instanceof Uint8Array) || input.dekRaw.byteLength !== DOC_DEK_BYTES) {
    throw new CryptoError("INVALID_PARAMETER", `DEK must be ${DOC_DEK_BYTES} bytes`);
  }
  if (
    input.expectedCiphertextSha256Hex !== undefined &&
    !HEX64_RE.test(input.expectedCiphertextSha256Hex)
  ) {
    throw new CryptoFormatError(
      "expectedCiphertextSha256Hex must be a 64-character lowercase hex SHA-256 digest"
    );
  }

  const dekCopy = new Uint8Array(new ArrayBuffer(DOC_DEK_BYTES));
  dekCopy.set(input.dekRaw);

  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  const queue = new ByteQueue();
  const hasExpectedDigest = input.expectedCiphertextSha256Hex !== undefined;
  const digest = hasExpectedDigest ? createSha256DigestStream() : null;
  let dekKey: CryptoKey | null = null;
  let chunkSize = 0;
  let noncePrefix: Uint8Array<ArrayBuffer> | null = null;
  let chunkIndex = 0;
  let eof = false;
  let headerParsed = false;

  const fillAtLeast = async (minBytes: number): Promise<void> => {
    while (!eof && queue.length < minBytes) {
      const { done, value } = await reader!.read();
      if (done) {
        eof = true;
        break;
      }
      if (value !== undefined) {
        if (!(value instanceof Uint8Array)) {
          throw new CryptoFormatError("Ciphertext stream chunks must be Uint8Array instances");
        }
        if (value.byteLength > 0) {
          const copy = new Uint8Array(new ArrayBuffer(value.byteLength));
          copy.set(value);
          if (digest) {
            await digest.write(copy);
          }
          queue.push(copy);
        }
      }
    }
  };

  return new ReadableStream<Uint8Array>({
    async start() {
      try {
        reader = ciphertextStream.getReader();
        dekKey = await importDekAesGcm(dekCopy);
      } finally {
        dekCopy.fill(0);
      }
    },

    async pull(controller) {
      try {
        if (!headerParsed) {
          await fillAtLeast(DOC_HEADER_SIZE);
          if (queue.length < DOC_HEADER_SIZE) {
            throw new CryptoFormatError("Truncated document container header");
          }
          const parsed = parseDocumentHeader(queue.shift(DOC_HEADER_SIZE));
          chunkSize = parsed.chunkSize;
          noncePrefix = parsed.noncePrefix;
          headerParsed = true;
        }

        const fullEncryptedChunkSize = chunkSize + DOC_GCM_TAG_BYTES;
        await fillAtLeast(fullEncryptedChunkSize + 1);

        if (queue.length > fullEncryptedChunkSize) {
          const encryptedChunk = queue.shift(fullEncryptedChunkSize);
          const nonce = buildChunkNonce(noncePrefix!, chunkIndex);
          const aad = buildChunkAad(input.docId, chunkSize, chunkIndex, false);
          let plainBuf: ArrayBuffer;
          try {
            plainBuf = await crypto.subtle.decrypt(
              { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
              dekKey!,
              encryptedChunk
            );
          } catch (err) {
            throw new CryptoAuthError(`Chunk ${chunkIndex} authentication failed`, { cause: err });
          }
          chunkIndex += 1;
          controller.enqueue(new Uint8Array(plainBuf));
          return;
        }

        if (queue.length < DOC_GCM_TAG_BYTES) {
          throw new CryptoFormatError("Missing or truncated final chunk");
        }
        if (queue.length === DOC_GCM_TAG_BYTES && chunkIndex > 0) {
          throw new CryptoFormatError("Unexpected empty trailing chunk");
        }

        const finalEncryptedChunk = queue.shift(queue.length);
        const nonce = buildChunkNonce(noncePrefix!, chunkIndex);
        const aad = buildChunkAad(input.docId, chunkSize, chunkIndex, true);
        let plainBuf: ArrayBuffer;
        try {
          plainBuf = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
            dekKey!,
            finalEncryptedChunk
          );
        } catch (err) {
          throw new CryptoAuthError(`Final chunk ${chunkIndex} authentication failed`, {
            cause: err,
          });
        }

        if (digest && input.expectedCiphertextSha256Hex !== undefined) {
          const actualDigest = await digest.finalizeHex();
          if (
            !timingSafeEqualBytes(
              utf8Encode(actualDigest),
              utf8Encode(input.expectedCiphertextSha256Hex)
            )
          ) {
            throw new CryptoAuthError("Document ciphertext SHA-256 integrity mismatch");
          }
        }

        if (plainBuf.byteLength > 0) {
          controller.enqueue(new Uint8Array(plainBuf));
        }
        controller.close();
        reader?.releaseLock();
      } catch (err) {
        await reader?.cancel(err).catch(() => {});
        reader?.releaseLock();
        controller.error(err);
      }
    },

    async cancel(reason) {
      dekCopy.fill(0);
      await reader?.cancel(reason).catch(() => {});
      reader?.releaseLock();
    },
  });
}
