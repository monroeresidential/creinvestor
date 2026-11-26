import { encodeHex, randomBytes, timingSafeEqualBytes } from "@server/crypto";
import { utf8Encode } from "@server/crypto/encoding";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_DIGITS = 6;
export const TOTP_WINDOW_STEPS = 1; // ±30s clock skew

export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31]!;
  }
  return output;
}

export function decodeBase32(input: string): Uint8Array<ArrayBuffer> {
  const clean = input.replace(/[\s=-]+/g, "").toUpperCase();
  if (clean.length === 0) {
    throw new Error("Empty Base32 secret");
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]!);
    if (idx === -1) {
      throw new Error("Invalid Base32 character");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const buf = new Uint8Array(new ArrayBuffer(out.length));
  buf.set(out);
  return buf;
}

export function generateTotpSecret(): string {
  // 20 random bytes (160-bit RFC 4226 / RFC 6238 standard secret)
  return encodeBase32(randomBytes(20));
}

export function buildTotpUri(options: {
  issuer: string;
  accountName: string;
  secretBase32: string;
}): string {
  const issuer = encodeURIComponent(options.issuer);
  const label = encodeURIComponent(`${options.issuer}:${options.accountName}`);
  return `otpauth://totp/${label}?secret=${options.secretBase32}&issuer=${issuer}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD_SECONDS}`;
}

export async function generateTotpCodeForStep(
  secretBase32: string,
  step: number
): Promise<string> {
  const keyBytes = decodeBase32(secretBase32);
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(step / 0x100000000);
  const low = step >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, counterBuf));
  const offset = mac[mac.byteLength - 1]! & 0x0f;
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    ((mac[offset + 1]! & 0xff) << 16) |
    ((mac[offset + 2]! & 0xff) << 8) |
    (mac[offset + 3]! & 0xff);
  const otp = binary % 10 ** TOTP_DIGITS;
  return otp.toString().padStart(TOTP_DIGITS, "0");
}

export async function verifyTotpCode(options: {
  secretBase32: string;
  code: string;
  lastUsedStep: number | null;
  nowMs?: number;
}): Promise<{ valid: true; matchedStep: number } | { valid: false }> {
  const normalized = options.code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false };
  }
  const nowStep = Math.floor((options.nowMs ?? Date.now()) / 1000 / TOTP_PERIOD_SECONDS);
  const providedBytes = utf8Encode(normalized);

  for (let delta = -TOTP_WINDOW_STEPS; delta <= TOTP_WINDOW_STEPS; delta++) {
    const step = nowStep + delta;
    if (options.lastUsedStep !== null && step <= options.lastUsedStep) {
      continue; // Replay prevention: never accept a step already consumed or older
    }
    const expected = await generateTotpCodeForStep(options.secretBase32, step);
    if (timingSafeEqualBytes(providedBytes, utf8Encode(expected))) {
      return { valid: true, matchedStep: step };
    }
  }
  return { valid: false };
}

export async function sha256Hex(value: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", utf8Encode(value));
  return encodeHex(new Uint8Array(buf));
}

export function normalizeRecoveryCode(code: string): string {
  return code.replace(/[\s-]+/g, "").toUpperCase();
}

export async function generateRecoveryCodes(count = 10): Promise<
  Array<{ plaintext: string; hash: string }>
> {
  const results: Array<{ plaintext: string; hash: string }> = [];
  for (let i = 0; i < count; i++) {
    // 10 bytes -> 16 base32 chars -> formatted XXXX-XXXX-XXXX-XXXX (80 bits of entropy)
    const raw = encodeBase32(randomBytes(10)).slice(0, 16);
    const plaintext = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
    const hash = await sha256Hex(`recovery:${normalizeRecoveryCode(plaintext)}`);
    results.push({ plaintext, hash });
  }
  return results;
}

export async function hashRecoveryCode(code: string): Promise<string> {
  return sha256Hex(`recovery:${normalizeRecoveryCode(code)}`);
}

export function generateSixDigitOtp(): string {
  // Rejection sampling to avoid modulo bias on 10^6.
  const limit = Math.floor(0x100000000 / 1_000_000) * 1_000_000;
  while (true) {
    const buf = randomBytes(4);
    const val = new DataView(buf.buffer).getUint32(0, false);
    if (val < limit) {
      return (val % 1_000_000).toString().padStart(6, "0");
    }
  }
}
