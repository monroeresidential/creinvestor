import { applyD1Migrations, env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { SECURITY_HEADERS } from "@shared/security-headers";
import publicHeadersRaw from "../public/_headers?raw";
import devVarsExampleRaw from "../.dev.vars.example?raw";
import wranglerJsoncRaw from "../wrangler.jsonc?raw";

function parseGlobalHeadersBlock(raw: string): Record<string, string> {
  const result: Record<string, string> = {};
  let inGlobalBlock = false;

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t")) {
      inGlobalBlock = trimmed === "/*";
      continue;
    }

    if (inGlobalBlock) {
      const colonIdx = trimmed.indexOf(":");
      if (colonIdx > 0) {
        const key = trimmed.slice(0, colonIdx).trim();
        const value = trimmed.slice(colonIdx + 1).trim();
        result[key] = value;
      }
    }
  }

  return result;
}

function stripJsonComments(raw: string): string {
  return raw
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith("//"))
    .join("\n");
}

describe("Commit 1: Scaffold, Cloudflare bindings, and security headers", () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  it("keeps public/_headers in exact parity with Worker SECURITY_HEADERS", () => {
    const parsed = parseGlobalHeadersBlock(publicHeadersRaw);

    for (const [key, expectedValue] of Object.entries(SECURITY_HEADERS)) {
      expect(parsed[key]).toBe(expectedValue);
    }

    // Security invariants from threat model
    expect(parsed["Content-Security-Policy"]).toContain("https://challenges.cloudflare.com");
    expect(parsed["Content-Security-Policy"]).not.toContain("unsafe-eval");
    expect(parsed["Content-Security-Policy"]).not.toContain("unsafe-inline");
    expect(parsed["X-Frame-Options"]).toBe("DENY");
    expect(parsed["Strict-Transport-Security"]).toBe("max-age=63072000");
  });

  it("configures wrangler.jsonc with run_worker_first for /api/* and page loads, and disables preview_urls", () => {
    const config = JSON.parse(stripJsonComments(wranglerJsoncRaw)) as {
      preview_urls?: boolean;
      assets?: {
        run_worker_first?: boolean | string[];
      };
    };

    expect(config.preview_urls).toBe(false);
    expect(config.assets?.run_worker_first).toEqual(["!/assets/*", "/*"]);
  });

  it("keeps .dev.vars.example strictly to empty production secret placeholders", () => {
    const entries: Record<string, string> = {};
    for (const line of devVarsExampleRaw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      expect(eq).toBeGreaterThan(0);
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim();
      entries[key] = val;
    }

    expect(Object.keys(entries).sort()).toEqual([
      "ENCRYPTION_MASTER_KEY",
      "SETUP_TOKEN",
      "TURNSTILE_SECRET_KEY",
      "TURNSTILE_SITE_KEY",
    ]);
    for (const value of Object.values(entries)) {
      expect(value).toBe("");
    }
    expect(devVarsExampleRaw).not.toContain("DEV_ALLOW_LOCALHOST");
    expect(devVarsExampleRaw).not.toContain("1x00000000000000000000AA");
  });

  it("serves /api/health with D1 migration verified and strict security headers", async () => {
    const response = await SELF.fetch("https://creinvestor.app/api/health", {
      headers: { "Sec-Fetch-Mode": "navigate" },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");

    for (const [key, expectedValue] of Object.entries(SECURITY_HEADERS)) {
      expect(response.headers.get(key)).toBe(expectedValue);
    }

    const body = (await response.json()) as {
      status: string;
      app: string;
      database: string;
      schemaVersion: string;
    };
    expect(body).toEqual({
      status: "ok",
      app: "creinvestor",
      database: "ok",
      schemaVersion: "0007_deal_rooms_commitments_insights",
    });
  });

  it("returns 404 on /.well-known/security.txt until a firm contact is configured", async () => {
    const response = await SELF.fetch("https://creinvestor.app/.well-known/security.txt");
    expect(response.status).toBe(404);
    expect(response.headers.get("Content-Type")).toContain("text/plain");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("Content-Security-Policy")).toBe(
      SECURITY_HEADERS["Content-Security-Policy"]
    );
  });

  it("returns 404 JSON with security headers and no-store on unknown API routes", async () => {
    const response = await SELF.fetch("https://creinvestor.app/api/does-not-exist");
    expect(response.status).toBe(404);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
  });

  it("serves / and deep SPA routes with security headers", async () => {
    for (const route of ["/", "/app/updates", "/sponsor/crm/contacts"]) {
      const response = await SELF.fetch(`https://creinvestor.app${route}`);
      expect(response.status).toBe(200);
      expect(response.headers.get("Content-Type")).toContain("text/html");

      for (const [key, expectedValue] of Object.entries(SECURITY_HEADERS)) {
        expect(response.headers.get(key)).toBe(expectedValue);
      }
    }
  });

  it("verifies R2, KV, and SQLite Durable Object bindings in workerd", async () => {
    await env.DOCS_BUCKET.put("health-check.bin", new Uint8Array([1, 2, 3, 4]));
    const obj = await env.DOCS_BUCKET.get("health-check.bin");
    expect(obj).not.toBeNull();
    expect(new Uint8Array(await obj!.arrayBuffer())).toEqual(new Uint8Array([1, 2, 3, 4]));
    await env.DOCS_BUCKET.delete("health-check.bin");

    await env.APP_CACHE.put("branding:test", "ok");
    expect(await env.APP_CACHE.get("branding:test")).toBe("ok");
    await env.APP_CACHE.delete("branding:test");

    const limiterStub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName("test-key"));
    const limiterRes = await limiterStub.fetch("https://do/health");
    expect(limiterRes.status).toBe(200);
    expect(await limiterRes.json()).toEqual({ status: "ok", durableObject: "SecurityLimiter" });

    const auditStub = env.AUDIT_SEQUENCER.get(env.AUDIT_SEQUENCER.idFromName("singleton"));
    const auditRes = await auditStub.fetch("https://do/health");
    expect(auditRes.status).toBe(200);
    expect(await auditRes.json()).toEqual({ status: "ok", durableObject: "AuditSequencer" });
  });
});
