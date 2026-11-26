import { timingSafeEqualBytes } from "@server/crypto";
import { decodeStrictBase64, encodeBase64, utf8Decode, utf8Encode } from "@server/crypto/encoding";

export const COSE_ALG_ES256 = -7;
export const COSE_ALG_RS256 = -257;

export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function decodeBase64Url(input: string): Uint8Array {
  const cleaned = input.trim();
  if (!/^[A-Za-z0-9_-]+$/.test(cleaned)) {
    throw new Error("Invalid base64url encoding");
  }
  const padded = cleaned.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (cleaned.length % 4)) % 4);
  return decodeStrictBase64(padded);
}

/**
 * Plan v5 §4 Commit 7: Passkeys bind strictly to the configured canonical domain RP ID
 * and are explicitly blocked on `*.workers.dev`.
 */
export function isPasskeyDomainAllowed(canonicalDomain: string | null | undefined): boolean {
  if (!canonicalDomain) return false;
  const host = canonicalDomain.trim().toLowerCase();
  if (!host || host.endsWith(".workers.dev") || host === "workers.dev") {
    return false;
  }
  return true;
}

export function expectedWebAuthnOrigin(canonicalDomain: string): string {
  const host = canonicalDomain.trim().toLowerCase();
  return `https://${host}`;
}

// ─────────────────────── Minimal Strict CBOR Decoder (RFC 8949 subset for WebAuthn) ───────────────────────

type CborValue = number | Uint8Array | string | CborValue[] | Map<number | string, CborValue> | boolean | null;

class CborReader {
  private offset = 0;
  constructor(private readonly data: Uint8Array) {}

  get position(): number {
    return this.offset;
  }

  private readUint(ai: number): number {
    if (ai < 24) return ai;
    if (ai === 24) {
      this.ensure(1);
      const v = this.data[this.offset++]!;
      if (v < 24) throw new Error("Non-canonical CBOR uint8 encoding");
      return v;
    }
    if (ai === 25) {
      this.ensure(2);
      const v = (this.data[this.offset]! << 8) | this.data[this.offset + 1]!;
      this.offset += 2;
      if (v < 256) throw new Error("Non-canonical CBOR uint16 encoding");
      return v;
    }
    if (ai === 26) {
      this.ensure(4);
      const view = new DataView(this.data.buffer, this.data.byteOffset + this.offset, 4);
      this.offset += 4;
      const v = view.getUint32(0, false);
      if (v < 65536) throw new Error("Non-canonical CBOR uint32 encoding");
      return v;
    }
    throw new Error(`Unsupported CBOR additional info: ${ai}`);
  }

  private ensure(n: number): void {
    if (n < 0 || this.offset + n > this.data.byteLength) {
      throw new Error("Truncated CBOR input");
    }
  }

  readValue(depth = 0): CborValue {
    if (depth > 8) throw new Error("CBOR nesting depth exceeded");
    this.ensure(1);
    const initial = this.data[this.offset++]!;
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    switch (major) {
      case 0: // unsigned integer
        return this.readUint(ai);
      case 1: // negative integer (-1 - n)
        return -1 - this.readUint(ai);
      case 2: {
        // byte string
        const len = this.readUint(ai);
        this.ensure(len);
        const slice = this.data.slice(this.offset, this.offset + len);
        this.offset += len;
        return slice;
      }
      case 3: {
        // text string
        const len = this.readUint(ai);
        this.ensure(len);
        const slice = this.data.subarray(this.offset, this.offset + len);
        this.offset += len;
        return utf8Decode(slice);
      }
      case 4: {
        // array
        const len = this.readUint(ai);
        if (len > 128) throw new Error("CBOR array too large");
        const arr: CborValue[] = [];
        for (let i = 0; i < len; i++) {
          arr.push(this.readValue(depth + 1));
        }
        return arr;
      }
      case 5: {
        // map
        const len = this.readUint(ai);
        if (len > 128) throw new Error("CBOR map too large");
        const map = new Map<number | string, CborValue>();
        for (let i = 0; i < len; i++) {
          const key = this.readValue(depth + 1);
          if (typeof key !== "number" && typeof key !== "string") {
            throw new Error("Unsupported CBOR map key type");
          }
          if (map.has(key)) {
            throw new Error("Duplicate CBOR map key");
          }
          const val = this.readValue(depth + 1);
          map.set(key, val);
        }
        return map;
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22 || ai === 23) return null;
        throw new Error(`Unsupported CBOR simple value: ${ai}`);
      }
      default:
        throw new Error(`Unsupported CBOR major type: ${major}`);
    }
  }
}

function parseCosePublicKeyToSpki(
  coseMap: Map<number | string, CborValue>
): Promise<{ spkiB64: string; algorithm: number }> {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);

  if (kty === 2 && alg === COSE_ALG_ES256) {
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new Error("Invalid ES256 COSE public key parameters");
    }
    return (async () => {
      const key = await crypto.subtle.importKey(
        "jwk",
        {
          kty: "EC",
          crv: "P-256",
          x: encodeBase64Url(x),
          y: encodeBase64Url(y),
          ext: true,
        },
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["verify"]
      );
      const spki = await crypto.subtle.exportKey("spki", key);
      return { spkiB64: encodeBase64(new Uint8Array(spki)), algorithm: COSE_ALG_ES256 };
    })();
  }

  if (kty === 3 && alg === COSE_ALG_RS256) {
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array) || n.length < 256) {
      throw new Error("Invalid RS256 COSE public key parameters");
    }
    return (async () => {
      const key = await crypto.subtle.importKey(
        "jwk",
        {
          kty: "RSA",
          n: encodeBase64Url(n),
          e: encodeBase64Url(e),
          ext: true,
        },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        true,
        ["verify"]
      );
      const spki = await crypto.subtle.exportKey("spki", key);
      return { spkiB64: encodeBase64(new Uint8Array(spki)), algorithm: COSE_ALG_RS256 };
    })();
  }

  throw new Error(`Unsupported WebAuthn COSE key algorithm (${String(alg)})`);
}

/**
 * Converts a WebAuthn ASN.1 DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
 * into the 64-byte IEEE P1363 raw `r || s` format required by Web Crypto `ECDSA`.
 */
function derEcdsaToRawP256(der: Uint8Array): Uint8Array {
  let offset = 0;
  if (der.length < 8 || der[offset++] !== 0x30) {
    throw new Error("Invalid DER ECDSA signature sequence");
  }
  let seqLen = der[offset++]!;
  if ((seqLen & 0x80) !== 0) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes !== 1 || offset >= der.length) throw new Error("Invalid DER sequence length");
    seqLen = der[offset++]!;
  }
  if (offset + seqLen !== der.length) {
    throw new Error("DER ECDSA signature trailing bytes");
  }

  const readInt32 = (): Uint8Array => {
    if (offset + 2 > der.length || der[offset++] !== 0x02) {
      throw new Error("Invalid DER integer tag");
    }
    const len = der[offset++]!;
    if (len === 0 || offset + len > der.length) {
      throw new Error("Invalid DER integer length");
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;
    // Strip single leading 0x00 sign padding byte if present
    if (slice.length === 33 && slice[0] === 0x00) {
      slice = slice.subarray(1);
    }
    if (slice.length > 32) {
      throw new Error("DER integer exceeds P-256 coordinate size");
    }
    const out = new Uint8Array(32);
    out.set(slice, 32 - slice.length);
    return out;
  };

  const r = readInt32();
  const s = readInt32();
  if (offset !== der.length) {
    throw new Error("Unexpected extra data after DER ECDSA r/s");
  }
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data as unknown as BufferSource);
  return new Uint8Array(digest);
}

interface ParsedClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}

function parseAndVerifyClientData(
  clientDataJSONB64Url: string,
  expectedType: "webauthn.create" | "webauthn.get",
  expectedChallenge: string,
  canonicalDomain: string
): { ok: true; clientDataBytes: Uint8Array } | { ok: false; reason: string } {
  let clientDataBytes: Uint8Array;
  let parsed: ParsedClientData;
  try {
    clientDataBytes = decodeBase64Url(clientDataJSONB64Url);
    const rawJson: unknown = JSON.parse(utf8Decode(clientDataBytes));
    if (!rawJson || typeof rawJson !== "object" || Array.isArray(rawJson)) {
      return { ok: false, reason: "WebAuthn clientDataJSON must be a JSON object" };
    }
    parsed = rawJson as ParsedClientData;
  } catch {
    return { ok: false, reason: "Malformed WebAuthn clientDataJSON" };
  }

  if (parsed.type !== expectedType) {
    return { ok: false, reason: `Unexpected WebAuthn clientData type: ${String(parsed.type)}` };
  }
  if (parsed.crossOrigin === true) {
    return { ok: false, reason: "Cross-origin WebAuthn ceremonies are prohibited" };
  }
  if (
    typeof parsed.challenge !== "string" ||
    !timingSafeEqualBytes(utf8Encode(parsed.challenge), utf8Encode(expectedChallenge))
  ) {
    return { ok: false, reason: "WebAuthn challenge mismatch" };
  }

  const expectedOrigin = expectedWebAuthnOrigin(canonicalDomain);
  if (parsed.origin !== expectedOrigin) {
    return { ok: false, reason: "WebAuthn origin does not match canonical domain" };
  }

  return { ok: true, clientDataBytes };
}

export async function verifyWebAuthnRegistration(options: {
  attestationObjectB64Url: string;
  clientDataJSONB64Url: string;
  expectedChallenge: string;
  canonicalDomain: string;
}): Promise<
  | {
      ok: true;
      credentialId: string;
      publicKeySpkiB64: string;
      algorithm: number;
      signCount: number;
    }
  | { ok: false; reason: string }
> {
  if (!isPasskeyDomainAllowed(options.canonicalDomain)) {
    return { ok: false, reason: "Passkeys require a custom canonical domain (blocked on *.workers.dev)" };
  }

  const cdCheck = parseAndVerifyClientData(
    options.clientDataJSONB64Url,
    "webauthn.create",
    options.expectedChallenge,
    options.canonicalDomain
  );
  if (!cdCheck.ok) return cdCheck;

  try {
    const attBytes = decodeBase64Url(options.attestationObjectB64Url);
    const reader = new CborReader(attBytes);
    const attMap = reader.readValue();
    if (reader.position !== attBytes.byteLength) {
      return { ok: false, reason: "Trailing bytes after WebAuthn attestationObject" };
    }
    if (!(attMap instanceof Map)) {
      return { ok: false, reason: "Attestation object must be a CBOR map" };
    }
    const authData = attMap.get("authData");
    if (!(authData instanceof Uint8Array) || authData.length < 37) {
      return { ok: false, reason: "Missing or truncated authenticatorData" };
    }

    const rpIdHash = authData.subarray(0, 32);
    const expectedRpIdHash = await sha256Bytes(utf8Encode(options.canonicalDomain.trim().toLowerCase()));
    if (!timingSafeEqualBytes(rpIdHash, expectedRpIdHash)) {
      return { ok: false, reason: "Authenticator rpIdHash mismatch" };
    }

    const flags = authData[32]!;
    const userPresent = (flags & 0x01) !== 0;
    const userVerified = (flags & 0x04) !== 0;
    const attestedCredDataPresent = (flags & 0x40) !== 0;
    const extensionDataPresent = (flags & 0x80) !== 0;
    if (!userPresent || !userVerified) {
      return { ok: false, reason: "Passkey registration requires User Present (UP) and User Verified (UV)" };
    }
    if (!attestedCredDataPresent) {
      return { ok: false, reason: "Missing attested credential data flag" };
    }

    const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
    const signCount = view.getUint32(33, false);

    // Attested credential data starts at offset 37: 16B AAGUID + 2B credIdLen + credId + COSE key (+ optional CBOR extensions if ED flag 0x80 set)
    if (authData.length < 55) {
      return { ok: false, reason: "Truncated attested credential data" };
    }
    const credIdLen = view.getUint16(53, false);
    if (credIdLen === 0 || credIdLen > 1023 || 55 + credIdLen >= authData.length) {
      return { ok: false, reason: "Invalid credentialId length" };
    }
    const credIdBytes = authData.subarray(55, 55 + credIdLen);
    const coseSlice = authData.subarray(55 + credIdLen);
    const coseReader = new CborReader(coseSlice);
    const coseVal = coseReader.readValue();
    if (!(coseVal instanceof Map)) {
      return { ok: false, reason: "Attested COSE public key must be a CBOR map" };
    }
    if (extensionDataPresent) {
      if (coseReader.position >= coseSlice.byteLength) {
        return { ok: false, reason: "Extension data flag (ED) set but extension CBOR map missing" };
      }
      const extVal = coseReader.readValue();
      if (!(extVal instanceof Map)) {
        return { ok: false, reason: "Authenticator extension data must be a CBOR map" };
      }
    }
    if (coseReader.position !== coseSlice.byteLength) {
      return { ok: false, reason: "Trailing bytes after authenticatorData CBOR payload" };
    }

    const { spkiB64, algorithm } = await parseCosePublicKeyToSpki(coseVal);
    return {
      ok: true,
      credentialId: encodeBase64Url(credIdBytes),
      publicKeySpkiB64: spkiB64,
      algorithm,
      signCount,
    };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : "Failed to verify passkey registration",
    };
  }
}

export async function verifyWebAuthnAssertion(options: {
  authenticatorDataB64Url: string;
  clientDataJSONB64Url: string;
  signatureB64Url: string;
  storedPublicKeySpkiB64: string;
  storedAlgorithm: number;
  storedSignCount: number;
  expectedChallenge: string;
  canonicalDomain: string;
}): Promise<{ ok: true; newSignCount: number } | { ok: false; reason: string }> {
  if (!isPasskeyDomainAllowed(options.canonicalDomain)) {
    return { ok: false, reason: "Passkeys require a custom canonical domain (blocked on *.workers.dev)" };
  }

  const cdCheck = parseAndVerifyClientData(
    options.clientDataJSONB64Url,
    "webauthn.get",
    options.expectedChallenge,
    options.canonicalDomain
  );
  if (!cdCheck.ok) return cdCheck;

  try {
    const authData = decodeBase64Url(options.authenticatorDataB64Url);
    if (authData.length < 37) {
      return { ok: false, reason: "Truncated authenticatorData" };
    }

    const rpIdHash = authData.subarray(0, 32);
    const expectedRpIdHash = await sha256Bytes(utf8Encode(options.canonicalDomain.trim().toLowerCase()));
    if (!timingSafeEqualBytes(rpIdHash, expectedRpIdHash)) {
      return { ok: false, reason: "Authenticator rpIdHash mismatch" };
    }

    const flags = authData[32]!;
    const userPresent = (flags & 0x01) !== 0;
    const userVerified = (flags & 0x04) !== 0;
    const extensionDataPresent = (flags & 0x80) !== 0;
    if (!userPresent || !userVerified) {
      return { ok: false, reason: "Passkey authentication requires User Present (UP) and User Verified (UV)" };
    }
    if (extensionDataPresent) {
      if (authData.length <= 37) {
        return { ok: false, reason: "Extension data flag (ED) set but extension CBOR map missing" };
      }
      const extSlice = authData.subarray(37);
      const extReader = new CborReader(extSlice);
      const extVal = extReader.readValue();
      if (!(extVal instanceof Map) || extReader.position !== extSlice.byteLength) {
        return { ok: false, reason: "Invalid authenticator extension data in assertion" };
      }
    } else if (authData.length !== 37) {
      return { ok: false, reason: "Unexpected trailing bytes in assertion authenticatorData" };
    }

    const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
    const newSignCount = view.getUint32(33, false);
    if ((options.storedSignCount > 0 || newSignCount > 0) && newSignCount <= options.storedSignCount) {
      return { ok: false, reason: "Passkey signature counter did not advance (possible cloned authenticator)" };
    }

    const clientDataHash = await sha256Bytes(cdCheck.clientDataBytes);
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);

    const spkiBytes = decodeStrictBase64(options.storedPublicKeySpkiB64);
    const sigBytes = decodeBase64Url(options.signatureB64Url);

    let verified = false;
    if (options.storedAlgorithm === COSE_ALG_ES256) {
      const pubKey = await crypto.subtle.importKey(
        "spki",
        spkiBytes as unknown as BufferSource,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
      const rawSig = derEcdsaToRawP256(sigBytes);
      verified = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pubKey,
        rawSig as unknown as BufferSource,
        signedData as unknown as BufferSource
      );
    } else if (options.storedAlgorithm === COSE_ALG_RS256) {
      const pubKey = await crypto.subtle.importKey(
        "spki",
        spkiBytes as unknown as BufferSource,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );
      verified = await crypto.subtle.verify(
        { name: "RSASSA-PKCS1-v1_5" },
        pubKey,
        sigBytes as unknown as BufferSource,
        signedData as unknown as BufferSource
      );
    } else {
      return { ok: false, reason: "Unsupported stored passkey algorithm" };
    }

    if (!verified) {
      return { ok: false, reason: "Invalid WebAuthn assertion signature" };
    }

    return { ok: true, newSignCount };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : "Failed to verify WebAuthn assertion",
    };
  }
}
