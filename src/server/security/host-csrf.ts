import type { Env } from "@server/env";
import { isVerifiedLocalhost } from "./turnstile";

// Supports standard ASCII TLDs and punycode TLDs (xn--...) per L1.
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;

export function normalizeCanonicalDomain(
  input: string,
  options?: { allowLocalhost?: boolean }
): string | null {
  const cleaned = input.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (cleaned === "localhost" || cleaned === "127.0.0.1") {
    return options?.allowLocalhost ? cleaned : null;
  }
  // Never allow *.workers.dev as canonical domain (defeats post-setup workers.dev lockdown - L1).
  if (cleaned === "workers.dev" || cleaned.endsWith(".workers.dev")) {
    return null;
  }
  if (!DOMAIN_RE.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function extractRequestHostname(request: Request): string {
  return new URL(request.url).hostname.toLowerCase();
}

export function isRequestOnCanonicalDomain(
  request: Request,
  canonicalDomain: string,
  env: Env
): boolean {
  const reqHost = extractRequestHostname(request);
  const canonical = canonicalDomain.toLowerCase();
  if (reqHost === canonical) {
    return true;
  }
  if (
    isVerifiedLocalhost(request, env) &&
    (canonical === "localhost" || canonical === "127.0.0.1")
  ) {
    return true;
  }
  return false;
}

export function buildCanonicalOrigin(canonicalDomain: string, request: Request, env: Env): string {
  if (
    isVerifiedLocalhost(request, env) &&
    (canonicalDomain === "localhost" || canonicalDomain === "127.0.0.1")
  ) {
    return new URL(request.url).origin;
  }
  return `https://${canonicalDomain}`;
}

export const CSRF_EXEMPT_PATH_PREFIXES: readonly string[] = Object.freeze([]);

export function isCsrfExemptPath(pathname: string): boolean {
  return CSRF_EXEMPT_PATH_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

export function validateCsrfRequest(options: {
  request: Request;
  env: Env;
  canonicalDomain: string | null;
  setupCompleted: boolean;
}): { ok: true } | { ok: false; reason: string } {
  const method = options.request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return { ok: true };
  }

  const url = new URL(options.request.url);

  // RFC 8058 One-Click List-Unsubscribe POST comes directly from external mail providers
  // with `application/x-www-form-urlencoded` and no browser Origin header.
  // The path token is opaque, 256-bit random, hashed in D1, and scoped strictly to 1 email + 1 list.
  if (
    method === "POST" &&
    /^\/api\/email\/unsubscribe\/[A-Za-z0-9_-]{32,128}$/.test(url.pathname)
  ) {
    return { ok: true };
  }

  // OAuth 2.1 Bearer-token MCP & PKCE token endpoints: non-browser clients call POST /api/mcp or
  // POST /api/oauth/token without cookies or Origin. Cookie-bearing requests are NEVER exempt here
  // (and both routes also explicitly reject any Cookie header).
  if (
    method === "POST" &&
    (url.pathname === "/api/mcp" || url.pathname === "/api/oauth/token") &&
    !options.request.headers.get("Cookie")
  ) {
    return { ok: true };
  }

  if (isCsrfExemptPath(url.pathname)) {
    return { ok: true };
  }

  const fetchSite = options.request.headers.get("Sec-Fetch-Site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return { ok: false, reason: "Cross-site request blocked by Sec-Fetch-Site" };
  }

  const contentType = options.request.headers.get("Content-Type") ?? "";
  const lowerContentType = contentType.toLowerCase();
  const isBodylessDelete = method === "DELETE" && lowerContentType === "";
  const isJsonOrMultipart =
    lowerContentType.startsWith("application/json") ||
    lowerContentType.startsWith("multipart/form-data");
  if (!isBodylessDelete && !isJsonOrMultipart) {
    return {
      ok: false,
      reason: "Mutating API requests require application/json or multipart/form-data",
    };
  }

  const expectedOrigin =
    options.setupCompleted && options.canonicalDomain
      ? buildCanonicalOrigin(options.canonicalDomain, options.request, options.env)
      : url.origin;

  const origin = options.request.headers.get("Origin");
  if (origin) {
    if (origin !== expectedOrigin) {
      return { ok: false, reason: "Origin mismatch" };
    }
    return { ok: true };
  }

  const referer = options.request.headers.get("Referer");
  if (referer) {
    try {
      if (new URL(referer).origin === expectedOrigin) {
        return { ok: true };
      }
    } catch {
      return { ok: false, reason: "Invalid Referer header" };
    }
    return { ok: false, reason: "Referer origin mismatch" };
  }

  return { ok: false, reason: "Missing Origin header on state-changing request" };
}
