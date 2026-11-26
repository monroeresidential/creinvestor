import { decryptField, type KeyRing } from "@server/crypto";
import { FIRM_SETTINGS_ROW_UUID } from "@server/db/schema";
import type { Env } from "@server/env";

const CLOUDFLARE_TEST_KEY_PREFIXES = ["1x", "2x", "3x"];
const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export function isVerifiedLocalhost(request: Request, env: Env): boolean {
  if (env.DEV_ALLOW_LOCALHOST !== "true") {
    return false;
  }
  const host = new URL(request.url).hostname.toLowerCase();
  return host === "localhost" || host === "127.0.0.1";
}

export function isTurnstileTestKey(key: string): boolean {
  return CLOUDFLARE_TEST_KEY_PREFIXES.some((prefix) => key.startsWith(prefix));
}

export interface ResolvedTurnstileConfig {
  siteKey: string | null;
  secretKey: string | null;
  source: "firm_settings" | "env" | "none";
}

export function resolvePublicTurnstileSiteKey(
  env: Env,
  firmSiteKey: string | null
): string | null {
  return firmSiteKey ?? env.TURNSTILE_SITE_KEY ?? null;
}

export async function resolveTurnstileConfig(options: {
  env: Env;
  ring: KeyRing | null;
  firmSiteKey: string | null;
  firmSecretKeyEnc: string | null;
}): Promise<ResolvedTurnstileConfig> {
  if (options.firmSiteKey && options.firmSecretKeyEnc && options.ring) {
    const secretKey = await decryptField(options.ring, {
      table: "firm_settings",
      column: "turnstile_secret_key",
      rowId: FIRM_SETTINGS_ROW_UUID,
      ciphertext: options.firmSecretKeyEnc,
    });
    return { siteKey: options.firmSiteKey, secretKey, source: "firm_settings" };
  }
  if (options.env.TURNSTILE_SITE_KEY && options.env.TURNSTILE_SECRET_KEY) {
    return {
      siteKey: options.env.TURNSTILE_SITE_KEY,
      secretKey: options.env.TURNSTILE_SECRET_KEY,
      source: "env",
    };
  }
  return { siteKey: null, secretKey: null, source: "none" };
}

/**
 * Probes Cloudflare Turnstile siteverify before persisting an admin settings override
 * so a mistyped secret key cannot lock everyone out of signing in (M4).
 */
export async function probeTurnstileSecret(options: {
  secretKey: string;
  fetcher?: typeof fetch;
}): Promise<{ ok: true } | { ok: false; reason: string }> {
  const form = new URLSearchParams();
  form.set("secret", options.secretKey);
  form.set("response", "creinvestor-settings-probe-token");
  try {
    const fetchImpl = options.fetcher ?? fetch;
    const res = await fetchImpl(TURNSTILE_VERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    if (!res.ok) {
      return { ok: false, reason: "Turnstile verification endpoint returned an error" };
    }
    const payload = (await res.json()) as { "error-codes"?: string[] };
    const codes = payload["error-codes"] ?? [];
    if (codes.includes("invalid-input-secret") || codes.includes("missing-input-secret")) {
      return { ok: false, reason: "Turnstile secret key was rejected by Cloudflare" };
    }
    return { ok: true };
  } catch {
    return { ok: false, reason: "Unable to reach Cloudflare Turnstile verification endpoint" };
  }
}

export async function verifyTurnstileToken(options: {
  request: Request;
  env: Env;
  config: ResolvedTurnstileConfig;
  token: string | undefined;
  expectedHostname?: string | null;
  expectedAction?: string;
  fetcher?: typeof fetch;
}): Promise<{ ok: true } | { ok: false; reason: string }> {
  const localDev = isVerifiedLocalhost(options.request, options.env);

  if (!options.config.siteKey || !options.config.secretKey) {
    if (localDev) {
      return { ok: true };
    }
    return { ok: false, reason: "Turnstile is not configured" };
  }

  // Reject Cloudflare published test keys outside verified localhost (P-H2).
  if (
    !localDev &&
    (isTurnstileTestKey(options.config.siteKey) || isTurnstileTestKey(options.config.secretKey))
  ) {
    return {
      ok: false,
      reason: "Turnstile test keys are not permitted outside localhost development",
    };
  }

  if (!options.token || options.token.trim().length === 0) {
    return { ok: false, reason: "Missing Turnstile verification token" };
  }

  if (localDev && isTurnstileTestKey(options.config.secretKey)) {
    return { ok: true };
  }

  const form = new URLSearchParams();
  form.set("secret", options.config.secretKey);
  form.set("response", options.token.trim());
  const ip = options.request.headers.get("CF-Connecting-IP");
  if (ip) {
    form.set("remoteip", ip);
  }

  try {
    const fetchImpl = options.fetcher ?? fetch;
    const res = await fetchImpl(TURNSTILE_VERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    if (!res.ok) {
      return { ok: false, reason: "Turnstile verification service error" };
    }
    const payload = (await res.json()) as {
      success?: boolean;
      hostname?: string;
      action?: string;
    };
    if (payload.success !== true) {
      return { ok: false, reason: "Turnstile challenge failed" };
    }
    // Require Turnstile hostname & action to match whenever expected (L4 & Nit).
    if (!localDev && options.expectedHostname) {
      if (
        !payload.hostname ||
        payload.hostname.toLowerCase() !== options.expectedHostname.toLowerCase()
      ) {
        return { ok: false, reason: "Turnstile hostname mismatch" };
      }
    }
    if (options.expectedAction) {
      if (!payload.action || payload.action !== options.expectedAction) {
        return { ok: false, reason: "Turnstile action mismatch" };
      }
    }
    return { ok: true };
  } catch {
    return { ok: false, reason: "Turnstile verification unreachable" };
  }
}
