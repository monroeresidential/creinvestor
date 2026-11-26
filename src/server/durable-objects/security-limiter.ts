import { DurableObject } from "cloudflare:workers";
import type { Env } from "@server/env";

export interface RateLimitCheckRequest {
  windowMs: number;
  softLimit: number;
  maxDelayMs?: number;
}

export interface RateLimitCheckResponse {
  allowed: boolean;
  attemptsInWindow: number;
  retryAfterMs: number;
  requireTurnstile: boolean;
}

/**
 * SQLite-backed Durable Object sharded per rate-limit / challenge key.
 * Uses sliding-window progressive delays + Turnstile escalation instead of hard lockouts
 * so attackers cannot DoS sponsor admins out of their own accounts.
 */
export class SecurityLimiter extends DurableObject<Env> {
  private initialized = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS rate_hits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rate_hits_ts ON rate_hits(ts);
      CREATE TABLE IF NOT EXISTS challenges (
        key TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
    `);
    this.initialized = true;
  }

  override async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json({ status: "ok", durableObject: "SecurityLimiter" });
    }

    if (url.pathname === "/hit" && request.method === "POST") {
      const body = (await request.json()) as RateLimitCheckRequest;
      const windowMs = Math.max(1000, Math.min(body.windowMs, 24 * 60 * 60 * 1000));
      const softLimit = Math.max(1, Math.min(body.softLimit, 1000));
      const maxDelayMs = Math.max(1000, Math.min(body.maxDelayMs ?? 30_000, 120_000));
      const now = Date.now();
      const cutoff = now - windowMs;

      this.ctx.storage.sql.exec("DELETE FROM rate_hits WHERE ts < ?", cutoff);
      const countRow = this.ctx.storage.sql
        .exec<{ count: number; last_ts: number | null }>(
          "SELECT COUNT(*) AS count, MAX(ts) AS last_ts FROM rate_hits"
        )
        .one();

      const priorCount = countRow.count;
      const lastTs = countRow.last_ts;

      if (priorCount >= softLimit && lastTs !== null) {
        const excess = priorCount - softLimit;
        const requiredDelayMs = Math.min(maxDelayMs, 1000 * 2 ** Math.min(excess, 6));
        const elapsed = now - lastTs;
        if (elapsed < requiredDelayMs) {
          return Response.json({
            allowed: false,
            attemptsInWindow: priorCount,
            retryAfterMs: requiredDelayMs - elapsed,
            requireTurnstile: true,
          } satisfies RateLimitCheckResponse);
        }
      }

      this.ctx.storage.sql.exec("INSERT INTO rate_hits (ts) VALUES (?)", now);
      return Response.json({
        allowed: true,
        attemptsInWindow: priorCount + 1,
        retryAfterMs: 0,
        requireTurnstile: priorCount + 1 >= Math.max(2, Math.floor(softLimit / 2)),
      } satisfies RateLimitCheckResponse);
    }

    if (url.pathname === "/reset" && request.method === "POST") {
      this.ctx.storage.sql.exec("DELETE FROM rate_hits");
      return Response.json({ ok: true });
    }

    if (url.pathname === "/challenge/put" && request.method === "POST") {
      const { key, value, ttlMs } = (await request.json()) as {
        key: string;
        value: string;
        ttlMs: number;
      };
      const now = Date.now();
      this.ctx.storage.sql.exec("DELETE FROM challenges WHERE expires_at <= ?", now);
      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO challenges (key, value, expires_at) VALUES (?, ?, ?)",
        key,
        value,
        now + Math.max(1000, ttlMs)
      );
      return Response.json({ ok: true });
    }

    if (url.pathname === "/challenge/consume" && request.method === "POST") {
      const { key } = (await request.json()) as { key: string };
      const now = Date.now();
      this.ctx.storage.sql.exec("DELETE FROM challenges WHERE expires_at <= ?", now);
      const rows = this.ctx.storage.sql
        .exec<{ value: string }>("SELECT value FROM challenges WHERE key = ?", key)
        .toArray();
      if (rows.length === 0) {
        return Response.json({ found: false });
      }
      this.ctx.storage.sql.exec("DELETE FROM challenges WHERE key = ?", key);
      return Response.json({ found: true, value: rows[0]!.value });
    }

    return new Response("Not Found", { status: 404 });
  }
}
