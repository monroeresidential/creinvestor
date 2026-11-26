import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  AUDIT_GENESIS_HASH,
  AUDIT_ROTATION_ACTION,
  CryptoAuthError,
  CryptoError,
  CryptoFormatError,
  CryptoKeyError,
  CryptoSizeMismatchError,
  DOC_HEADER_SIZE,
  HKDF_INFO,
  KeyRing,
  MAX_DOC_CHUNK_SIZE,
  MAX_DOC_PLAINTEXT_SIZE,
  MAX_KEY_VERSION,
  MIN_DOC_CHUNK_SIZE,
  calculateEncryptedDocumentSize,
  canonicalizeAuditPayload,
  canonicalizeMetadataJson,
  computeDocumentMetaMac,
  computeKeyFingerprint,
  createAuditRotationCheckpoint,
  decodeAndValidateMasterKey,
  decodeAndValidateSecretToken,
  decodeStrictHex,
  decryptDocumentStream,
  decryptField,
  encodeBase64,
  encodeHex,
  encryptDocumentForStorage,
  encryptDocumentStream,
  encryptField,
  generateDocumentDek,
  parseFieldKeyVersion,
  parseWrappedDekKeyVersion,
  reencryptField,
  rewrapDocumentDek,
  signAuditEntry,
  unwrapDocumentDek,
  verifyAuditChain,
  verifyDocumentMetaMac,
  verifyKeyFingerprint,
  wrapDocumentDek,
  type SignedAuditChainEntry,
} from "@server/crypto";
import {
  _encryptDocumentStreamWithNoncePrefix,
  _encryptFieldWithNonce,
  _wrapDocumentDekWithNonce,
} from "@server/crypto/_testing";

const TV_MASTER_KEY_V1 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const TV_MASTER_KEY_V2 = encodeBase64(
  new Uint8Array(Array.from({ length: 32 }, (_, i) => (0xff - i) & 0xff))
);
const TV_ROW_ID = "11111111-1111-4111-8111-111111111111";
const TV_DOC_ID = "22222222-2222-4222-8222-222222222222";
const TV_OTHER_DOC_ID = "33333333-3333-4333-8333-333333333333";
const TV_DEK = decodeStrictHex(
  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
);
const TV_FIELD_NONCE = decodeStrictHex("a0a1a2a3a4a5a6a7a8a9aaab");
const TV_WRAP_NONCE = decodeStrictHex("b0b1b2b3b4b5b6b7b8b9babb");
const TV_NONCE_PREFIX = decodeStrictHex("c0c1c2c3c4c5c6c7");

const SRC_FILES = import.meta.glob("../src/**/*.{ts,tsx}", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

function streamFromBytes(bytes: Uint8Array, sliceSize = 16384): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      if (bytes.byteLength > 0) {
        for (let offset = 0; offset < bytes.byteLength; offset += sliceSize) {
          controller.enqueue(bytes.subarray(offset, Math.min(bytes.byteLength, offset + sliceSize)));
        }
      }
      controller.close();
    },
  });
}

async function readAllBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array<ArrayBuffer>> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

describe("Commit 2: Crypto core, published test vectors, tamper & rotation checks", () => {
  describe("Module isolation & immutability invariants", () => {
    it("forbids any production file under src/ from importing deterministic _testing helpers", () => {
      const scannedPaths = Object.keys(SRC_FILES);
      expect(scannedPaths.length).toBeGreaterThan(0);
      expect(scannedPaths.some((p) => p.endsWith("/crypto/field.ts"))).toBe(true);
      expect(scannedPaths.some((p) => p.endsWith("/client/App.tsx"))).toBe(true);

      for (const [filePath, source] of Object.entries(SRC_FILES)) {
        if (filePath.endsWith("/crypto/_testing.ts")) continue;
        expect(source, `${filePath} must not import _testing`).not.toContain("_testing");
        if (!filePath.endsWith("/crypto/field.ts")) {
          expect(source, `${filePath} must not call encryptFieldCore`).not.toContain(
            "encryptFieldCore"
          );
        }
        if (!filePath.endsWith("/crypto/document.ts")) {
          expect(source, `${filePath} must not call wrapDocumentDekCore`).not.toContain(
            "wrapDocumentDekCore"
          );
          expect(source, `${filePath} must not call encryptDocumentStreamCore`).not.toContain(
            "encryptDocumentStreamCore"
          );
        }
      }
      expect(Object.isFrozen(HKDF_INFO)).toBe(true);
    });
  });

  describe("Key validation, fingerprinting, and KeyRing", () => {
    it("rejects empty, malformed, short, all-zero, low-diversity, and all-printable-ASCII keys", () => {
      expect(() => decodeAndValidateMasterKey("")).toThrow(CryptoKeyError);
      expect(() => decodeAndValidateMasterKey("changeme")).toThrow(CryptoKeyError);
      expect(() => decodeAndValidateMasterKey("not valid base64!!")).toThrow(CryptoKeyError);

      const bytes31 = new Uint8Array(Array.from({ length: 31 }, (_, i) => i));
      const bytes33 = new Uint8Array(Array.from({ length: 33 }, (_, i) => i));
      expect(() => decodeAndValidateMasterKey(encodeBase64(bytes31))).toThrow(CryptoKeyError);
      expect(() => decodeAndValidateMasterKey(encodeBase64(bytes33))).toThrow(CryptoKeyError);

      expect(() => decodeAndValidateMasterKey(encodeBase64(new Uint8Array(32)))).toThrow(
        CryptoKeyError
      );

      const lowDiv = new Uint8Array(32);
      for (let i = 0; i < 32; i++) lowDiv[i] = i % 4;
      expect(() => decodeAndValidateMasterKey(encodeBase64(lowDiv))).toThrow(CryptoKeyError);

      const asciiPassphrase = new TextEncoder().encode("ThisIsA32BytePrintablePassphrase");
      expect(asciiPassphrase.byteLength).toBe(32);
      expect(() => decodeAndValidateMasterKey(encodeBase64(asciiPassphrase))).toThrow(
        CryptoKeyError
      );

      expect(() => decodeAndValidateSecretToken("")).toThrow(CryptoKeyError);
      expect(() => decodeAndValidateSecretToken(encodeBase64(bytes31))).toThrow(CryptoKeyError);
      expect(() => decodeAndValidateSecretToken(encodeBase64(asciiPassphrase))).toThrow(
        CryptoKeyError
      );
      expect(decodeAndValidateSecretToken(encodeBase64(bytes33)).byteLength).toBe(33);
    });

    it("matches published Vector 1 key fingerprint and verifies in constant time", async () => {
      const fp = await computeKeyFingerprint(TV_MASTER_KEY_V1);
      expect(fp).toBe("b6d9b57a29edbdd6dd0308bdf8faf507aba38f1a4c0e0a06534dcb142985e00c");
      expect(await verifyKeyFingerprint(TV_MASTER_KEY_V1, fp)).toBe(true);
      expect(await verifyKeyFingerprint(TV_MASTER_KEY_V2, fp)).toBe(false);
      expect(await verifyKeyFingerprint("bad-key", fp)).toBe(false);
    });

    it("rejects duplicate fingerprints, mismatched expectedFingerprint, and out-of-bounds versions in KeyRing", async () => {
      const fp1 = await computeKeyFingerprint(TV_MASTER_KEY_V1);

      // Duplicate key bytes under two versions MUST fail (M4)
      await expect(
        KeyRing.create({
          activeVersion: 2,
          entries: [
            { version: 1, keyBase64: TV_MASTER_KEY_V1 },
            { version: 2, keyBase64: TV_MASTER_KEY_V1 },
          ],
        })
      ).rejects.toThrow(CryptoKeyError);

      // Mismatched expectedFingerprint MUST fail
      await expect(
        KeyRing.create({
          activeVersion: 1,
          entries: [
            {
              version: 1,
              keyBase64: TV_MASTER_KEY_V2,
              expectedFingerprint: fp1,
            },
          ],
        })
      ).rejects.toThrow(CryptoKeyError);

      // Version upper bound enforced (L7)
      await expect(
        KeyRing.create({
          activeVersion: MAX_KEY_VERSION + 1,
          entries: [{ version: MAX_KEY_VERSION + 1, keyBase64: TV_MASTER_KEY_V1 }],
        })
      ).rejects.toThrow(CryptoKeyError);

      // Valid expectedFingerprint succeeds
      const ring = await KeyRing.create({
        activeVersion: 1,
        entries: [
          { version: 1, keyBase64: TV_MASTER_KEY_V1, expectedFingerprint: fp1 },
          { version: 2, keyBase64: TV_MASTER_KEY_V2 },
        ],
      });
      expect(ring.activeVersion).toBe(1);
      expect(ring.versions()).toEqual([1, 2]);
      expect(() => ring.get(3)).toThrow(CryptoKeyError);
    });
  });

  describe("Field-level PII encryption (f1.k{N})", () => {
    it("matches published Vector 2 byte-for-byte", async () => {
      const ring = await KeyRing.create({
        activeVersion: 1,
        entries: [{ version: 1, keyBase64: TV_MASTER_KEY_V1 }],
      });

      const ct = await _encryptFieldWithNonce(
        ring,
        {
          table: "investor_profiles",
          column: "tax_id",
          rowId: TV_ROW_ID,
          plaintext: "12-3456789",
        },
        1,
        TV_FIELD_NONCE
      );

      expect(ct).toBe("f1.k1:oKGio6Slpqeoqaqr7wcezKQu7G1WJ7vpA6jwmd5E6j3oN36WZ+c=");
      expect(parseFieldKeyVersion(ct)).toBe(1);

      const pt = await decryptField(ring, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: TV_ROW_ID,
        ciphertext: ct,
      });
      expect(pt).toBe("12-3456789");
    });

    it("preserves leading BOM, rejects lone surrogates & non-UUID rowIds, enforces activeVersion only, and rotates cleanly", async () => {
      const ringV1 = await KeyRing.create({
        activeVersion: 1,
        entries: [{ version: 1, keyBase64: TV_MASTER_KEY_V1 }],
      });

      // Exact BOM round-trip (L3)
      const withBom = "\uFEFF123-45-6789";
      const bomCt = await encryptField(ringV1, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: TV_ROW_ID,
        plaintext: withBom,
      });
      expect(
        await decryptField(ringV1, {
          table: "investor_profiles",
          column: "tax_id",
          rowId: TV_ROW_ID,
          ciphertext: bomCt,
        })
      ).toBe(withBom);

      // Lone surrogate rejected (L3)
      await expect(
        encryptField(ringV1, {
          table: "investor_profiles",
          column: "tax_id",
          rowId: TV_ROW_ID,
          plaintext: "bad\uD800surrogate",
        })
      ).rejects.toThrow(CryptoFormatError);

      // Uppercase hex UUID or non-UUID rowId rejected (L8)
      await expect(
        encryptField(ringV1, {
          table: "investor_profiles",
          column: "tax_id",
          rowId: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
          plaintext: "123",
        })
      ).rejects.toThrow(CryptoError);
      await expect(
        encryptField(ringV1, {
          table: "investor_profiles",
          column: "tax_id",
          rowId: "not-a-uuid",
          plaintext: "123",
        })
      ).rejects.toThrow(CryptoError);

      // Fresh random 96-bit nonces
      const ctA = await encryptField(ringV1, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: TV_ROW_ID,
        plaintext: "123-45-6789",
      });
      const ctB = await encryptField(ringV1, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: TV_ROW_ID,
        plaintext: "123-45-6789",
      });
      expect(ctA).not.toBe(ctB);

      // Wrong rowId / column AAD MUST fail
      await expect(
        decryptField(ringV1, {
          table: "investor_profiles",
          column: "tax_id",
          rowId: TV_DOC_ID,
          ciphertext: ctA,
        })
      ).rejects.toThrow(CryptoAuthError);

      await expect(
        decryptField(ringV1, {
          table: "investor_profiles",
          column: "bank_account",
          rowId: TV_ROW_ID,
          ciphertext: ctA,
        })
      ).rejects.toThrow(CryptoAuthError);

      // Rotation always encrypts strictly to ring.activeVersion (M3)
      const ringV2 = await KeyRing.create({
        activeVersion: 2,
        entries: [
          { version: 1, keyBase64: TV_MASTER_KEY_V1 },
          { version: 2, keyBase64: TV_MASTER_KEY_V2 },
        ],
      });
      const rotated = await reencryptField(ringV2, {
        table: "investor_profiles",
        column: "tax_id",
        rowId: TV_ROW_ID,
        ciphertext: ctA,
      });
      expect(parseFieldKeyVersion(rotated)).toBe(2);

      // Oversized key version in ciphertext rejected (L7)
      expect(() => parseFieldKeyVersion(`f1.k${MAX_KEY_VERSION + 1}:AAAA`)).toThrow(
        CryptoFormatError
      );
    });
  });

  describe("DEK wrapping, Injective Document Metadata MAC, and STREAM document encryption", () => {
    it("matches published Vectors 3, 4a, 4b, and 5a-5d byte-for-byte", async () => {
      const ring = await KeyRing.create({
        activeVersion: 1,
        entries: [{ version: 1, keyBase64: TV_MASTER_KEY_V1 }],
      });

      // Vector 3: DEK Wrap
      const wrapped = await _wrapDocumentDekWithNonce(
        ring,
        { docId: TV_DOC_ID, dekRaw: TV_DEK },
        1,
        TV_WRAP_NONCE
      );
      expect(wrapped).toBe(
        "w1.k1:sLGys7S1tre4ubq7Ngk91CSfs4KVD1vRuE0XROV7hRi0yT+5GxOuBt9Gg57n/9o3Nit/D23H2yqgC9R9"
      );
      expect(parseWrappedDekKeyVersion(wrapped)).toBe(1);
      expect(
        encodeHex(await unwrapDocumentDek(ring, { docId: TV_DOC_ID, wrappedDek: wrapped }))
      ).toBe(encodeHex(TV_DEK));

      // Vector 4a & 4b: Injective Doc Meta MAC (M1: null !== "")
      const metaProfile = {
        docId: TV_DOC_ID,
        profileId: TV_ROW_ID,
        category: "tax_k1",
        r2Key: `enc/${TV_DOC_ID}`,
        wrappedDek: wrapped,
      };
      const metaMac = await computeDocumentMetaMac(ring, metaProfile);
      expect(metaMac).toBe(
        "m1.k1:b66e365915c32884dcfcea88793756b39b0170e10a3e013b702c4eb69d6624a3"
      );
      expect(await verifyDocumentMetaMac(ring, { ...metaProfile, mac: metaMac })).toBe(true);

      const metaNull = {
        docId: TV_DOC_ID,
        profileId: null,
        category: "offering",
        r2Key: `enc/${TV_DOC_ID}`,
        wrappedDek: wrapped,
      };
      const metaNullMac = await computeDocumentMetaMac(ring, metaNull);
      expect(metaNullMac).toBe(
        "m1.k1:87fce03441eb1bd3769e393310ec29d2fbc5da2deea3ac918961f21a956e6066"
      );
      // null MUST NOT verify as "" (M1)
      expect(
        await verifyDocumentMetaMac(ring, { ...metaNull, profileId: "", mac: metaNullMac })
      ).toBe(false);

      // Vector 5a: Empty file (L = 0)
      const encEmpty = _encryptDocumentStreamWithNoncePrefix(
        streamFromBytes(new Uint8Array(0)),
        {
          docId: TV_DOC_ID,
          declaredPlaintextLength: 0,
          dekRaw: TV_DEK,
          chunkSize: MIN_DOC_CHUNK_SIZE,
        },
        TV_NONCE_PREFIX
      );
      const [emptyCipher, emptyMeta] = await Promise.all([
        readAllBytes(encEmpty.ciphertextStream),
        encEmpty.digestPromise,
      ]);
      expect(emptyCipher.byteLength).toBe(33);
      expect(encodeHex(emptyCipher)).toBe(
        "435245450100010000c0c1c2c3c4c5c6c714af8496950782d46c2e46c83b143232"
      );
      expect(emptyMeta.ciphertextSha256Hex).toBe(
        "c2ab0ecb7795805560c28c010b0616c8e1a6f0e0200f139394b79831622ca2f6"
      );
      const decEmpty = await readAllBytes(
        decryptDocumentStream(streamFromBytes(emptyCipher), {
          docId: TV_DOC_ID,
          dekRaw: TV_DEK,
          expectedCiphertextSha256Hex: emptyMeta.ciphertextSha256Hex,
        })
      );
      expect(decEmpty.byteLength).toBe(0);

      // Vector 5b: Small file (L = 13)
      const smallPlain = new TextEncoder().encode("K-1 Tax Form\n");
      const encSmall = _encryptDocumentStreamWithNoncePrefix(
        streamFromBytes(smallPlain, 5),
        {
          docId: TV_DOC_ID,
          declaredPlaintextLength: smallPlain.byteLength,
          dekRaw: TV_DEK,
          chunkSize: MIN_DOC_CHUNK_SIZE,
        },
        TV_NONCE_PREFIX
      );
      const [smallCipher, smallMeta] = await Promise.all([
        readAllBytes(encSmall.ciphertextStream),
        encSmall.digestPromise,
      ]);
      expect(smallCipher.byteLength).toBe(46);
      expect(encodeHex(smallCipher)).toBe(
        "435245450100010000c0c1c2c3c4c5c6c724946161618ceb274d8128fbfdbebe4ed5cf753b2b2391b086426f667f"
      );
      expect(smallMeta.ciphertextSha256Hex).toBe(
        "0c8f6265a0505753e92406b3363ff0a12ec4aea99b73ddad3bbc588a19cb7a4f"
      );

      // Vector 5c: Exact 1-chunk multiple (L = 65536)
      const exactPlain = new Uint8Array(Array.from({ length: 65536 }, (_, i) => i & 0xff));
      const encExact = _encryptDocumentStreamWithNoncePrefix(
        streamFromBytes(exactPlain, 10000),
        {
          docId: TV_DOC_ID,
          declaredPlaintextLength: exactPlain.byteLength,
          dekRaw: TV_DEK,
          chunkSize: MIN_DOC_CHUNK_SIZE,
        },
        TV_NONCE_PREFIX
      );
      const [exactCipher, exactMeta] = await Promise.all([
        readAllBytes(encExact.ciphertextStream),
        encExact.digestPromise,
      ]);
      expect(exactCipher.byteLength).toBe(65569);
      expect(exactMeta.ciphertextSha256Hex).toBe(
        "b8fd275e8dc800760afc56bf3d3de648013e5c13385b7bfe62765c52460b81d7"
      );

      // Vector 5d: Multi-chunk (L = 65536 + 17)
      const multiPlain = new Uint8Array(Array.from({ length: 65536 + 17 }, (_, i) => (i * 7) & 0xff));
      const encMulti = _encryptDocumentStreamWithNoncePrefix(
        streamFromBytes(multiPlain, 12000),
        {
          docId: TV_DOC_ID,
          declaredPlaintextLength: multiPlain.byteLength,
          dekRaw: TV_DEK,
          chunkSize: MIN_DOC_CHUNK_SIZE,
        },
        TV_NONCE_PREFIX
      );
      const [multiCipher, multiMeta] = await Promise.all([
        readAllBytes(encMulti.ciphertextStream),
        encMulti.digestPromise,
      ]);
      expect(multiCipher.byteLength).toBe(65602);
      expect(multiMeta.ciphertextSha256Hex).toBe(
        "8eb31542509075bbe3b425323af1cc377586670026dfd75c2d3e9140593662e6"
      );
      expect(
        await readAllBytes(
          decryptDocumentStream(streamFromBytes(multiCipher, 11000), {
            docId: TV_DOC_ID,
            dekRaw: TV_DEK,
            expectedCiphertextSha256Hex: multiMeta.ciphertextSha256Hex,
          })
        )
      ).toEqual(multiPlain);
    });

    it("encrypts via encryptDocumentForStorage into R2, rotates DEK + metadata MAC without touching R2, and decrypts", async () => {
      const ringV1 = await KeyRing.create({
        activeVersion: 1,
        entries: [{ version: 1, keyBase64: TV_MASTER_KEY_V1 }],
      });

      const plaintext = new Uint8Array(
        Array.from({ length: 65536 * 2 + 500 }, (_, i) => (i * 13) & 0xff)
      );
      const { ciphertextStream, encryptedLength, wrappedDek: wrappedV1, digestPromise } =
        await encryptDocumentForStorage(ringV1, streamFromBytes(plaintext, 20000), {
          docId: TV_DOC_ID,
          declaredPlaintextLength: plaintext.byteLength,
          chunkSize: MIN_DOC_CHUNK_SIZE,
        });

      const r2Key = `enc/${TV_DOC_ID}`;
      const [putResult, digestInfo] = await Promise.all([
        env.DOCS_BUCKET.put(r2Key, ciphertextStream),
        digestPromise,
      ]);
      expect(putResult?.size).toBe(encryptedLength);
      expect(digestInfo.actualPlaintextLength).toBe(plaintext.byteLength);

      const metaV1 = {
        docId: TV_DOC_ID,
        profileId: TV_ROW_ID,
        category: "tax_k1",
        r2Key,
        wrappedDek: wrappedV1,
      };
      const macV1 = await computeDocumentMetaMac(ringV1, metaV1);
      expect(await verifyDocumentMetaMac(ringV1, { ...metaV1, mac: macV1 })).toBe(true);

      // Rotate DEK wrap & metadata MAC from v1 -> v2 without touching R2
      const ringBoth = await KeyRing.create({
        activeVersion: 2,
        entries: [
          { version: 1, keyBase64: TV_MASTER_KEY_V1 },
          { version: 2, keyBase64: TV_MASTER_KEY_V2 },
        ],
      });
      const wrappedV2 = await rewrapDocumentDek(ringBoth, {
        docId: TV_DOC_ID,
        wrappedDek: wrappedV1,
      });
      expect(parseWrappedDekKeyVersion(wrappedV2)).toBe(2);

      const metaV2 = { ...metaV1, wrappedDek: wrappedV2 };
      const macV2 = await computeDocumentMetaMac(ringBoth, metaV2);
      expect(macV2.startsWith("m1.k2:")).toBe(true);

      // Old MAC MUST NOT verify against new wrappedDek
      expect(await verifyDocumentMetaMac(ringBoth, { ...metaV2, mac: macV1 })).toBe(false);

      // Post-retirement verification with v2-only ring
      const ringV2Only = await KeyRing.create({
        activeVersion: 2,
        entries: [{ version: 2, keyBase64: TV_MASTER_KEY_V2 }],
      });
      expect(await verifyDocumentMetaMac(ringV2Only, { ...metaV2, mac: macV2 })).toBe(true);
      const unwrappedDek = await unwrapDocumentDek(ringV2Only, {
        docId: TV_DOC_ID,
        wrappedDek: wrappedV2,
      });
      const r2Obj = await env.DOCS_BUCKET.get(r2Key);
      expect(r2Obj).not.toBeNull();
      const decrypted = await readAllBytes(
        decryptDocumentStream(r2Obj!.body, {
          docId: TV_DOC_ID,
          dekRaw: unwrappedDek,
          expectedCiphertextSha256Hex: digestInfo.ciphertextSha256Hex,
        })
      );
      expect(decrypted).toEqual(plaintext);
      await env.DOCS_BUCKET.delete(r2Key);
    });

    it("rejects non-Uint8Array chunks, empty expected digest, chunk swaps, nonce-prefix tampers, and size limits", async () => {
      const dek = generateDocumentDek();

      // Non-Uint8Array (ArrayBuffer) chunk MUST fail instead of writing zeros (M5)
      const badChunkStream = new ReadableStream({
        start(controller) {
          controller.enqueue(new ArrayBuffer(16) as unknown as Uint8Array);
          controller.close();
        },
      });
      const badEnc = encryptDocumentStream(badChunkStream, {
        docId: TV_DOC_ID,
        declaredPlaintextLength: 16,
        dekRaw: dek,
        chunkSize: MIN_DOC_CHUNK_SIZE,
      });
      await expect(
        Promise.all([readAllBytes(badEnc.ciphertextStream), badEnc.digestPromise])
      ).rejects.toThrow(CryptoFormatError);

      // Synchronously rejects bad DEK length (L1) and > 50 MiB limit (L9)
      expect(() =>
        encryptDocumentStream(streamFromBytes(new Uint8Array(0)), {
          docId: TV_DOC_ID,
          declaredPlaintextLength: 0,
          dekRaw: new Uint8Array(new ArrayBuffer(16)),
        })
      ).toThrow(CryptoError);
      expect(() => calculateEncryptedDocumentSize(MAX_DOC_PLAINTEXT_SIZE + 1)).toThrow(
        CryptoSizeMismatchError
      );
      expect(calculateEncryptedDocumentSize(MAX_DOC_CHUNK_SIZE, MAX_DOC_CHUNK_SIZE)).toEqual({
        chunkCount: 1,
        encryptedLength: DOC_HEADER_SIZE + MAX_DOC_CHUNK_SIZE + 16,
      });

      // Build a 3-chunk ciphertext to test chunk swap & nonce-prefix tampering
      const plain3Chunk = new Uint8Array(
        Array.from({ length: MIN_DOC_CHUNK_SIZE * 2 + 100 }, (_, i) => (i * 3) & 0xff)
      );
      const enc3 = encryptDocumentStream(streamFromBytes(plain3Chunk), {
        docId: TV_DOC_ID,
        declaredPlaintextLength: plain3Chunk.byteLength,
        dekRaw: dek,
        chunkSize: MIN_DOC_CHUNK_SIZE,
      });
      const [validCipher, meta] = await Promise.all([
        readAllBytes(enc3.ciphertextStream),
        enc3.digestPromise,
      ]);

      // Empty expectedCiphertextSha256Hex MUST throw synchronously instead of skipping check (L2)
      expect(() =>
        decryptDocumentStream(streamFromBytes(validCipher), {
          docId: TV_DOC_ID,
          dekRaw: dek,
          expectedCiphertextSha256Hex: "",
        })
      ).toThrow(CryptoFormatError);

      // Swap chunk 0 and chunk 1 (L9)
      const fullChunkLen = MIN_DOC_CHUNK_SIZE + 16;
      const swapped = validCipher.slice();
      const c0 = validCipher.subarray(DOC_HEADER_SIZE, DOC_HEADER_SIZE + fullChunkLen);
      const c1 = validCipher.subarray(
        DOC_HEADER_SIZE + fullChunkLen,
        DOC_HEADER_SIZE + fullChunkLen * 2
      );
      swapped.set(c1, DOC_HEADER_SIZE);
      swapped.set(c0, DOC_HEADER_SIZE + fullChunkLen);
      await expect(
        readAllBytes(
          decryptDocumentStream(streamFromBytes(swapped), { docId: TV_DOC_ID, dekRaw: dek })
        )
      ).rejects.toThrow(CryptoAuthError);

      // Nonce-prefix bit flip in header (L9)
      const flippedNonce = validCipher.slice();
      flippedNonce[9] = (flippedNonce[9] ?? 0) ^ 0x80;
      await expect(
        readAllBytes(
          decryptDocumentStream(streamFromBytes(flippedNonce), { docId: TV_DOC_ID, dekRaw: dek })
        )
      ).rejects.toThrow(CryptoAuthError);

      // Bad magic, bad version, out-of-range chunkSize, header-only, truncated after chunk 0, trailing byte
      const badMagic = validCipher.slice();
      badMagic[0] = (badMagic[0] ?? 0) ^ 0xff;
      await expect(
        readAllBytes(decryptDocumentStream(streamFromBytes(badMagic), { docId: TV_DOC_ID, dekRaw: dek }))
      ).rejects.toThrow(CryptoFormatError);

      const badVer = validCipher.slice();
      badVer[4] = 0x02;
      await expect(
        readAllBytes(decryptDocumentStream(streamFromBytes(badVer), { docId: TV_DOC_ID, dekRaw: dek }))
      ).rejects.toThrow(CryptoFormatError);

      const hugeCs = validCipher.slice();
      new DataView(hugeCs.buffer).setUint32(5, MAX_DOC_CHUNK_SIZE + 1, false);
      await expect(
        readAllBytes(decryptDocumentStream(streamFromBytes(hugeCs), { docId: TV_DOC_ID, dekRaw: dek }))
      ).rejects.toThrow(CryptoFormatError);

      await expect(
        readAllBytes(
          decryptDocumentStream(streamFromBytes(validCipher.subarray(0, DOC_HEADER_SIZE)), {
            docId: TV_DOC_ID,
            dekRaw: dek,
          })
        )
      ).rejects.toThrow(CryptoFormatError);

      await expect(
        readAllBytes(
          decryptDocumentStream(
            streamFromBytes(validCipher.subarray(0, DOC_HEADER_SIZE + fullChunkLen)),
            { docId: TV_DOC_ID, dekRaw: dek }
          )
        )
      ).rejects.toThrow(CryptoAuthError);

      const trailing = new Uint8Array(validCipher.byteLength + 1);
      trailing.set(validCipher);
      await expect(
        readAllBytes(decryptDocumentStream(streamFromBytes(trailing), { docId: TV_DOC_ID, dekRaw: dek }))
      ).rejects.toThrow(CryptoAuthError);

      // Cross-document AAD swap & digest mismatch
      await expect(
        readAllBytes(
          decryptDocumentStream(streamFromBytes(validCipher), {
            docId: TV_OTHER_DOC_ID,
            dekRaw: dek,
          })
        )
      ).rejects.toThrow(CryptoAuthError);

      await expect(
        readAllBytes(
          decryptDocumentStream(streamFromBytes(validCipher), {
            docId: TV_DOC_ID,
            dekRaw: dek,
            expectedCiphertextSha256Hex: "0".repeat(64),
          })
        )
      ).rejects.toThrow(CryptoAuthError);

      // Valid round-trip still passes
      expect(
        await readAllBytes(
          decryptDocumentStream(streamFromBytes(validCipher), {
            docId: TV_DOC_ID,
            dekRaw: dek,
            expectedCiphertextSha256Hex: meta.ciphertextSha256Hex,
          })
        )
      ).toEqual(plain3Chunk);

      // Declared plaintext length mismatch (shorter & longer)
      const shortEnc = encryptDocumentStream(streamFromBytes(new Uint8Array(10)), {
        docId: TV_DOC_ID,
        declaredPlaintextLength: 20,
        dekRaw: dek,
        chunkSize: MIN_DOC_CHUNK_SIZE,
      });
      await expect(
        Promise.all([readAllBytes(shortEnc.ciphertextStream), shortEnc.digestPromise])
      ).rejects.toThrow(CryptoSizeMismatchError);

      const longEnc = encryptDocumentStream(streamFromBytes(new Uint8Array(30)), {
        docId: TV_DOC_ID,
        declaredPlaintextLength: 20,
        dekRaw: dek,
        chunkSize: MIN_DOC_CHUNK_SIZE,
      });
      await expect(
        Promise.all([readAllBytes(longEnc.ciphertextStream), longEnc.digestPromise])
      ).rejects.toThrow(CryptoSizeMismatchError);
    });
  });

  describe("Audit hash chain: injective canonicalization, JSON round-trip stability & rotation rules", () => {
    it("enforces JSON round-trip stability and rejects non-plain metadata values (H1)", () => {
      // Undefined object properties are omitted so JSON.stringify/JSON.parse round-trip is identical
      const meta = { b: 1, reason: undefined, a: "ok" };
      const c1 = canonicalizeMetadataJson(meta);
      const c2 = canonicalizeMetadataJson(JSON.parse(JSON.stringify(meta)));
      expect(c1).toBe('{"a":"ok","b":1}');
      expect(c2).toBe(c1);

      // Reject Date, Map, sparse arrays, undefined array items, NaN, Infinity, cycles
      expect(() => canonicalizeMetadataJson({ when: new Date() })).toThrow(CryptoError);
      expect(() => canonicalizeMetadataJson({ m: new Map() })).toThrow(CryptoError);
      const sparse = new Array(2);
      sparse[1] = 1;
      expect(() => canonicalizeMetadataJson({ arr: sparse })).toThrow(CryptoError);
      expect(() => canonicalizeMetadataJson({ arr: [undefined] })).toThrow(CryptoError);
      expect(() => canonicalizeMetadataJson({ n: Number.NaN })).toThrow(CryptoError);
      expect(() => canonicalizeMetadataJson({ n: Number.POSITIVE_INFINITY })).toThrow(CryptoError);
      const cyclic: Record<string, unknown> = {};
      cyclic.self = cyclic;
      expect(() => canonicalizeMetadataJson(cyclic)).toThrow(CryptoError);
    });

    it("produces strictly injective canonical audit payloads (M1)", () => {
      const base = {
        seq: 1,
        timestamp: "2026-11-26T15:00:00.000Z",
        actorId: null as string | null,
        actorRole: null as string | null,
        action: "doc.view",
        targetType: "document",
        targetId: "urn:x" as string | null,
        metadata: null,
      };
      const a = canonicalizeAuditPayload({ ...base, targetType: "document:urn", targetId: "x" });
      const b = canonicalizeAuditPayload({ ...base, targetType: "document", targetId: "urn:x" });
      expect(a.canonical).not.toBe(b.canonical);

      const nullActor = canonicalizeAuditPayload({ ...base, actorId: null });
      const emptyActor = canonicalizeAuditPayload({ ...base, actorId: "" });
      expect(nullActor.canonical).not.toBe(emptyActor.canonical);
    });

    it("matches published Vector 6 and strictly enforces rotation-checkpoint transitions (M2)", async () => {
      const ringV1 = await KeyRing.create({
        activeVersion: 1,
        entries: [{ version: 1, keyBase64: TV_MASTER_KEY_V1 }],
      });

      const entry1 = await signAuditEntry(ringV1, {
        prevHash: AUDIT_GENESIS_HASH,
        entry: {
          seq: 1,
          timestamp: "2026-11-26T15:00:00.000Z",
          actorId: "usr_admin",
          actorRole: "sponsor_admin",
          action: "doc.download",
          targetType: "document",
          targetId: TV_DOC_ID,
          metadata: { taxYear: 2025, category: "tax_k1", ignoredOptional: undefined },
        },
      });
      expect(entry1.entryHash).toBe(
        "40deb5b5acaac36f9ce48c2ea57965188ee530f9a8c22b1740a3af8617f081d7"
      );
      expect(entry1.metadataJson).toBe('{"category":"tax_k1","taxYear":2025}');

      // Simulate full D1 JSON.stringify/JSON.parse round-trip (SignedAuditChainEntry stores only metadataJson)
      const entry1RoundTripped: SignedAuditChainEntry = JSON.parse(
        JSON.stringify(entry1)
      ) as SignedAuditChainEntry;

      // Invalid precomputed metadataJson throws CryptoError (not raw SyntaxError)
      expect(() =>
        canonicalizeAuditPayload(
          { ...entry1, metadata: null },
          { precomputedMetadataJson: "{bad" }
        )
      ).toThrow(CryptoError);

      const ringBoth = await KeyRing.create({
        activeVersion: 2,
        entries: [
          { version: 1, keyBase64: TV_MASTER_KEY_V1 },
          { version: 2, keyBase64: TV_MASTER_KEY_V2 },
        ],
      });

      // Reject oldVersion === activeVersion and backward rotation (v2 -> v1) (L-b)
      await expect(
        createAuditRotationCheckpoint(ringBoth, {
          oldVersion: 2,
          prevHash: entry1.entryHash,
          entry: {
            seq: 2,
            timestamp: "2026-11-26T15:05:00.000Z",
            actorId: "usr_admin",
            actorRole: "sponsor_admin",
            action: AUDIT_ROTATION_ACTION,
            targetType: "key_version",
            targetId: "v2",
            metadata: null,
          },
        })
      ).rejects.toThrow(CryptoError);

      const ringBackwards = await KeyRing.create({
        activeVersion: 1,
        entries: [
          { version: 1, keyBase64: TV_MASTER_KEY_V1 },
          { version: 2, keyBase64: TV_MASTER_KEY_V2 },
        ],
      });
      await expect(
        createAuditRotationCheckpoint(ringBackwards, {
          oldVersion: 2,
          prevHash: entry1.entryHash,
          entry: {
            seq: 2,
            timestamp: "2026-11-26T15:05:00.000Z",
            actorId: "usr_admin",
            actorRole: "sponsor_admin",
            action: AUDIT_ROTATION_ACTION,
            targetType: "key_version",
            targetId: "v1",
            metadata: null,
          },
        })
      ).rejects.toThrow(CryptoError);

      // Valid v1 -> v2 checkpoint
      const checkpoint = await createAuditRotationCheckpoint(ringBoth, {
        oldVersion: 1,
        prevHash: entry1.entryHash,
        entry: {
          seq: 2,
          timestamp: "2026-11-26T15:05:00.000Z",
          actorId: "usr_admin",
          actorRole: "sponsor_admin",
          action: AUDIT_ROTATION_ACTION,
          targetType: "key_version",
          targetId: "v2",
          metadata: { from: 1, to: 2 },
        },
      });

      // Entry 3 signed under v2
      const entry3 = await signAuditEntry(ringBoth, {
        prevHash: checkpoint.entryHash,
        entry: {
          seq: 3,
          timestamp: "2026-11-26T15:10:00.000Z",
          actorId: "usr_lp",
          actorRole: "investor",
          action: "doc.download",
          targetType: "document",
          targetId: TV_DOC_ID,
          metadata: null,
        },
      });

      // Full chain verifies cleanly including expectedHeadHash & expectedHeadSeq
      expect(
        await verifyAuditChain(ringBoth, [entry1RoundTripped, checkpoint, entry3], {
          requireRotationPrevVerification: true,
          expectedHeadHash: entry3.entryHash,
          expectedHeadSeq: 3,
        })
      ).toEqual({ valid: true });

      // Post-retirement verification MUST supply startingPrevHash + startingKeyVersion from the locked R2 anchor
      const r2AnchorPrevHash = entry1.entryHash;
      const ringV2Only = await KeyRing.create({
        activeVersion: 2,
        entries: [{ version: 2, keyBase64: TV_MASTER_KEY_V2 }],
      });
      expect(
        await verifyAuditChain(ringV2Only, [checkpoint, entry3], {
          startingPrevHash: r2AnchorPrevHash,
          startingSeq: 2,
          startingKeyVersion: 1,
        })
      ).toEqual({ valid: true });

      // Omitting startingKeyVersion when startingPrevHash is provided MUST fail (M2 residual)
      expect(
        (
          await verifyAuditChain(ringV2Only, [checkpoint, entry3], {
            startingPrevHash: r2AnchorPrevHash,
            startingSeq: 2,
          })
        ).valid
      ).toBe(false);

      // M2 residual: Truncating checkpoint + appending forged v1 entries MUST fail when activeVersion is v2
      const forged2V1 = await signAuditEntry(ringV1, {
        prevHash: entry1.entryHash,
        entry: {
          seq: 2,
          timestamp: "2026-11-26T15:06:00.000Z",
          actorId: "attacker",
          actorRole: "sponsor_admin",
          action: "doc.download",
          targetType: "document",
          targetId: TV_DOC_ID,
          metadata: null,
        },
      });
      expect(
        (await verifyAuditChain(ringBoth, [entry1RoundTripped, forged2V1])).valid
      ).toBe(false);

      // L-a: Rewriting rotationPrevKeyVersion or non-hex rotationPrevMac on a checkpoint MUST fail even under v2-only ring
      const forgedCheckpointMeta: SignedAuditChainEntry = {
        ...checkpoint,
        rotationPrevKeyVersion: 7,
      };
      expect(
        (
          await verifyAuditChain(ringV2Only, [forgedCheckpointMeta, entry3], {
            startingPrevHash: r2AnchorPrevHash,
            startingSeq: 2,
            startingKeyVersion: 7,
          })
        ).valid
      ).toBe(false);

      const badHexRotMac: SignedAuditChainEntry = {
        ...checkpoint,
        rotationPrevMac: "deadbeef",
      };
      expect(
        (
          await verifyAuditChain(ringV2Only, [badHexRotMac, entry3], {
            startingPrevHash: r2AnchorPrevHash,
            startingSeq: 2,
            startingKeyVersion: 1,
          })
        ).valid
      ).toBe(false);

      // M2-1: Stripping rotation fields from a key.rotate checkpoint MUST fail
      const strippedCheckpoint: SignedAuditChainEntry = {
        ...checkpoint,
        rotationPrevMac: null,
        rotationPrevKeyVersion: null,
      };
      expect(
        (await verifyAuditChain(ringBoth, [entry1RoundTripped, strippedCheckpoint, entry3])).valid
      ).toBe(false);

      // M2-2: A v1 entry appended AFTER a v1->v2 checkpoint MUST fail
      const forgedOldKeyEntry = await signAuditEntry(ringV1, {
        prevHash: checkpoint.entryHash,
        entry: {
          seq: 3,
          timestamp: "2026-11-26T15:10:00.000Z",
          actorId: "attacker",
          actorRole: "sponsor_admin",
          action: "doc.download",
          targetType: "document",
          targetId: TV_DOC_ID,
          metadata: null,
        },
      });
      expect(
        (await verifyAuditChain(ringBoth, [entry1RoundTripped, checkpoint, forgedOldKeyEntry]))
          .valid
      ).toBe(false);

      // M2-3: Changing key version without a rotation checkpoint MUST fail
      const jumpEntry = await signAuditEntry(ringBoth, {
        prevHash: entry1.entryHash,
        entry: {
          seq: 2,
          timestamp: "2026-11-26T15:05:00.000Z",
          actorId: "usr_admin",
          actorRole: "sponsor_admin",
          action: "doc.download",
          targetType: "document",
          targetId: TV_DOC_ID,
          metadata: null,
        },
      });
      expect((await verifyAuditChain(ringBoth, [entry1RoundTripped, jumpEntry])).valid).toBe(false);

      // L-c: Already-locked input stream aborts ciphertextStream cleanly without hanging
      const lockedStream = streamFromBytes(new Uint8Array(10));
      const lockHolder = lockedStream.getReader();
      const lockedEnc = encryptDocumentStream(lockedStream, {
        docId: TV_DOC_ID,
        declaredPlaintextLength: 10,
        dekRaw: generateDocumentDek(),
        chunkSize: MIN_DOC_CHUNK_SIZE,
      });
      await expect(
        Promise.all([readAllBytes(lockedEnc.ciphertextStream), lockedEnc.digestPromise])
      ).rejects.toThrow();
      lockHolder.releaseLock();
    });
  });
});
