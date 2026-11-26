import { CryptoFormatError } from "./errors";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const STRICT_HEX_RE = /^(?:[0-9a-f]{2})*$/;

export function utf8Encode(value: string): Uint8Array<ArrayBuffer> {
  if (!value.isWellFormed()) {
    throw new CryptoFormatError("String contains lone UTF-16 surrogates");
  }
  const encoded = textEncoder.encode(value);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

export function utf8Decode(bytes: Uint8Array): string {
  try {
    return textDecoder.decode(bytes);
  } catch {
    throw new CryptoFormatError("Invalid UTF-8 plaintext bytes");
  }
}

export function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function decodeStrictBase64(input: string): Uint8Array<ArrayBuffer> {
  if (input.length === 0 || input.length % 4 !== 0 || !STRICT_BASE64_RE.test(input)) {
    throw new CryptoFormatError("Invalid base64 encoding");
  }
  const binary = atob(input);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  // Re-encode check catches non-canonical trailing bits in padded base64.
  if (encodeBase64(out) !== input) {
    throw new CryptoFormatError("Non-canonical base64 encoding");
  }
  return out;
}

export function encodeHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function decodeStrictHex(input: string): Uint8Array<ArrayBuffer> {
  if (input.length % 2 !== 0 || !STRICT_HEX_RE.test(input)) {
    throw new CryptoFormatError("Invalid lowercase hex encoding");
  }
  const out = new Uint8Array(new ArrayBuffer(input.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(input.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (a: BufferSource, b: BufferSource) => boolean;
  };
  if (typeof subtle.timingSafeEqual === "function") {
    const aCopy = new Uint8Array(new ArrayBuffer(a.byteLength));
    aCopy.set(a);
    const bCopy = new Uint8Array(new ArrayBuffer(b.byteLength));
    bCopy.set(b);
    return subtle.timingSafeEqual(aCopy, bCopy);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(buf);
  return buf;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const arr of arrays) {
    total += arr.byteLength;
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

export function writeUint32BE(value: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new CryptoFormatError(`Value out of uint32 range: ${value}`);
  }
  const buf = new Uint8Array(new ArrayBuffer(4));
  const view = new DataView(buf.buffer);
  view.setUint32(0, value, false);
  return buf;
}

export function readUint32BE(bytes: Uint8Array, offset: number): number {
  if (offset < 0 || offset + 4 > bytes.byteLength) {
    throw new CryptoFormatError("Insufficient bytes to read uint32");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 4);
  return view.getUint32(0, false);
}
