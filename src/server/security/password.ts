import { argon2id, argon2Verify, setWASMModules } from "argon2-wasm-edge";
// Static WASM imports bundled by Wrangler / @cloudflare/vite-plugin (no runtime WebAssembly.compile).
import argon2WASM from "argon2-wasm-edge/wasm/argon2.wasm";
import blake2bWASM from "argon2-wasm-edge/wasm/blake2b.wasm";
import { randomBytes } from "@server/crypto";

let wasmInitialized = false;

function ensureWasmInitialized(): void {
  if (!wasmInitialized) {
    setWASMModules({ argon2WASM, blake2bWASM });
    wasmInitialized = true;
  }
}

/**
 * OWASP minimum Argon2id parameters: m = 19 MiB (19456 KiB), t = 2, p = 1.
 * Build-time choice only — never silently downgraded at runtime.
 */
export const ARGON2ID_PARAMS = Object.freeze({
  parallelism: 1,
  iterations: 2,
  memorySize: 19456,
  hashLength: 32,
  outputType: "encoded" as const,
});

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;

// Precomputed valid Argon2id hash (m=19456, t=2, p=1) used for timing-safe dummy verification on unknown users.
let cachedDummyHashPromise: Promise<string> | null = null;

function getDummyHash(): Promise<string> {
  if (!cachedDummyHashPromise) {
    cachedDummyHashPromise = hashPasswordInternal("creinvestor-dummy-timing-password-never-used");
  }
  return cachedDummyHashPromise;
}

export function validatePasswordPolicy(password: string): string | null {
  if (typeof password !== "string") {
    return "Password must be a string";
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters`;
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    return `Password must be at most ${MAX_PASSWORD_LENGTH} characters`;
  }
  return null;
}

async function hashPasswordInternal(password: string): Promise<string> {
  ensureWasmInitialized();
  const salt = randomBytes(16);
  return argon2id({
    ...ARGON2ID_PARAMS,
    password,
    salt,
  });
}

export async function hashPassword(password: string): Promise<string> {
  const error = validatePasswordPolicy(password);
  if (error) {
    throw new Error(error);
  }
  return hashPasswordInternal(password);
}

export async function verifyPassword(password: string, encodedHash: string): Promise<boolean> {
  if (
    typeof password !== "string" ||
    password.length === 0 ||
    password.length > MAX_PASSWORD_LENGTH ||
    !encodedHash.startsWith("$argon2id$v=19$")
  ) {
    return false;
  }
  ensureWasmInitialized();
  try {
    return await argon2Verify({ password, hash: encodedHash });
  } catch {
    return false;
  }
}

export async function verifyDummyPassword(password: string): Promise<void> {
  const dummyHash = await getDummyHash();
  await verifyPassword(password.slice(0, MAX_PASSWORD_LENGTH), dummyHash);
}

export function needsPasswordRehash(encodedHash: string): boolean {
  const match = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(encodedHash);
  if (!match) return true;
  const mem = Number.parseInt(match[1]!, 10);
  const iter = Number.parseInt(match[2]!, 10);
  const par = Number.parseInt(match[3]!, 10);
  return (
    mem < ARGON2ID_PARAMS.memorySize ||
    iter < ARGON2ID_PARAMS.iterations ||
    par < ARGON2ID_PARAMS.parallelism
  );
}
