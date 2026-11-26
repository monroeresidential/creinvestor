import { Hono } from "hono";
import { z } from "zod";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import type { EmailListType } from "@server/security/email-service";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { sha256Hex } from "@server/security/totp";

const lookupPrefsSchema = z.object({
  token: z.string().min(16).max(256),
});

const updatePrefsSchema = z.object({
  token: z.string().min(16).max(256),
  investorUpdatesOptOut: z.boolean().optional(),
  marketingProspectsOptOut: z.boolean().optional(),
});

async function checkPublicEmailRateLimit(
  env: Env,
  bucketKey: string,
  softLimit = 30
): Promise<boolean> {
  const stub = env.SECURITY_LIMITER.get(env.SECURITY_LIMITER.idFromName(bucketKey));
  const res = await stub.fetch("https://limiter/hit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ windowMs: 5 * 60_000, softLimit, maxDelayMs: 30_000 }),
  });
  const data = (await res.json()) as { allowed: boolean };
  return data.allowed;
}

export function createPublicEmailRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  // GET MUST NEVER unsubscribe (prevents enterprise email link scanners from auto-unsubscribing users!).
  router.get(
    "/unsubscribe/:token",
    enforceManifestPolicy("GET /api/email/unsubscribe/:token"),
    async (c) => {
      return c.json(
        {
          ok: false,
          message:
            "One-click unsubscribe requires HTTP POST per RFC 8058. Use your email client's Unsubscribe button or open the email preference center link.",
        },
        405
      );
    }
  );

  // RFC 8058 One-Click Unsubscribe POST (token in path scoped strictly to 1 email + 1 list)
  router.post(
    "/unsubscribe/:token",
    enforceManifestPolicy("POST /api/email/unsubscribe/:token"),
    async (c) => {
      const rawToken = c.req.param("token");
      if (!rawToken || rawToken.length < 24 || rawToken.length > 256) {
        return c.json({ error: "Invalid unsubscribe token" }, 400);
      }

      // Loose per-IP backstop (high ceiling for shared mail providers) + validate token BEFORE spawning a per-token limiter DO!
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipKey = await sha256Hex(`unsub_ip:${ip}`);
      if (!(await checkPublicEmailRateLimit(c.env, ipKey, 500))) {
        return c.json({ error: "Too many requests" }, 429);
      }

      const tokenHash = await sha256Hex(`unsub:rfc8058_one_click:${rawToken}`);
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const row = await db
        .prepare(
          `SELECT id, email, list_type FROM email_unsubscribe_tokens
           WHERE token_hash = ?1 AND purpose = 'rfc8058_one_click' AND expires_at > ?2`
        )
        .bind(tokenHash, nowIso)
        .first<{ id: string; email: string; list_type: EmailListType }>();

      if (!row) {
        return c.json({ error: "Invalid or expired unsubscribe token" }, 404);
      }

      // Per-token limiter only for verified tokens (prevents random-token DO creation spam)
      if (!(await checkPublicEmailRateLimit(c.env, `unsub_tok:${tokenHash}`, 20))) {
        return c.json({ error: "Too many requests" }, 429);
      }

      const stmts: D1PreparedStatement[] = [
        db
          .prepare(
            `INSERT INTO email_unsubscribes (id, email, list_type, source, unsubscribed_at)
             VALUES (?1, ?2, ?3, 'one_click_rfc8058', ?4)
             ON CONFLICT(email, list_type) DO UPDATE SET source = 'one_click_rfc8058', unsubscribed_at = excluded.unsubscribed_at`
          )
          .bind(crypto.randomUUID(), row.email, row.list_type, nowIso),
      ];
      if (row.list_type === "investor_updates") {
        stmts.push(
          db
            .prepare("UPDATE contacts SET email_opt_out = 1, updated_at = ?1 WHERE email = ?2")
            .bind(nowIso, row.email)
        );
      }
      await db.batch(stmts);

      await appendAuditLog(c.env, {
        actorId: null,
        actorRole: "public",
        action: "email.unsubscribed_rfc8058",
        targetType: "email_list",
        targetId: row.id, // Never log raw token or raw email!
        metadata: { listType: row.list_type },
      }).catch(() => {});

      return c.json({ ok: true, unsubscribed: true, listType: row.list_type });
    }
  );

  // Preference Center Lookup (#token= stripped from fragment by SPA and POSTed here)
  router.post(
    "/preferences/lookup",
    enforceManifestPolicy("POST /api/email/preferences/lookup"),
    async (c) => {
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipKey = await sha256Hex(`emailpref:${ip}`);
      if (!(await checkPublicEmailRateLimit(c.env, ipKey, 60))) {
        return c.json({ error: "Too many requests" }, 429);
      }

      const parsed = lookupPrefsSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid token payload" }, 400);
      }

      const tokenHash = await sha256Hex(`unsub:preference_center:${parsed.data.token}`);
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const row = await db
        .prepare(
          `SELECT id, email, list_type FROM email_unsubscribe_tokens
           WHERE token_hash = ?1 AND purpose = 'preference_center' AND expires_at > ?2`
        )
        .bind(tokenHash, nowIso)
        .first<{ id: string; email: string; list_type: EmailListType }>();

      if (!row) {
        return c.json({ error: "Invalid or expired preference link" }, 404);
      }

      const { results: unsubs } = await db
        .prepare("SELECT list_type FROM email_unsubscribes WHERE email = ?1")
        .bind(row.email)
        .all<{ list_type: string }>();

      const unsubSet = new Set(unsubs.map((u) => u.list_type));
      const [localPart, domainPart] = row.email.split("@");
      const maskedEmail = `${(localPart ?? "*").slice(0, 2)}***@${domainPart ?? "***"}`;

      return c.json({
        ok: true,
        maskedEmail,
        preferences: {
          investorUpdatesOptOut: unsubSet.has("investor_updates"),
          marketingProspectsOptOut: unsubSet.has("marketing_prospects"),
        },
      });
    }
  );

  router.post(
    "/preferences/update",
    enforceManifestPolicy("POST /api/email/preferences/update"),
    async (c) => {
      const ip = c.req.raw.headers.get("CF-Connecting-IP") ?? "unknown";
      const ipKey = await sha256Hex(`emailpref:${ip}`);
      if (!(await checkPublicEmailRateLimit(c.env, ipKey, 60))) {
        return c.json({ error: "Too many requests" }, 429);
      }

      const parsed = updatePrefsSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) {
        return c.json({ error: "Invalid preferences payload" }, 400);
      }

      const tokenHash = await sha256Hex(`unsub:preference_center:${parsed.data.token}`);
      const db = primaryDb(c.env.DB);
      const nowIso = new Date().toISOString();

      const row = await db
        .prepare(
          `SELECT id, email FROM email_unsubscribe_tokens
           WHERE token_hash = ?1 AND purpose = 'preference_center' AND expires_at > ?2`
        )
        .bind(tokenHash, nowIso)
        .first<{ id: string; email: string }>();

      if (!row) {
        return c.json({ error: "Invalid or expired preference link" }, 404);
      }

      const statements: D1PreparedStatement[] = [];
      const applyToggle = (listType: EmailListType, optOut: boolean | undefined) => {
        if (optOut === undefined) return;
        if (optOut) {
          statements.push(
            db
              .prepare(
                `INSERT INTO email_unsubscribes (id, email, list_type, source, unsubscribed_at)
                 VALUES (?1, ?2, ?3, 'preference_center', ?4)
                 ON CONFLICT(email, list_type) DO UPDATE SET source = 'preference_center', unsubscribed_at = excluded.unsubscribed_at`
              )
              .bind(crypto.randomUUID(), row.email, listType, nowIso)
          );
        } else {
          statements.push(
            db
              .prepare("DELETE FROM email_unsubscribes WHERE email = ?1 AND list_type = ?2")
              .bind(row.email, listType)
          );
        }
      };

      applyToggle("investor_updates", parsed.data.investorUpdatesOptOut);
      applyToggle("marketing_prospects", parsed.data.marketingProspectsOptOut);

      if (statements.length > 0) {
        await db.batch(statements);
      }

      const { results: remaining } = await db
        .prepare("SELECT list_type FROM email_unsubscribes WHERE email = ?1")
        .bind(row.email)
        .all<{ list_type: string }>();

      // Only touch contacts.email_opt_out when investorUpdatesOptOut was explicitly toggled
      // so opting out of marketingProspects alone never clears an existing sponsor-set opt-out.
      if (parsed.data.investorUpdatesOptOut !== undefined) {
        await db
          .prepare("UPDATE contacts SET email_opt_out = ?1, updated_at = ?2 WHERE email = ?3")
          .bind(parsed.data.investorUpdatesOptOut ? 1 : 0, nowIso, row.email)
          .run();
      }

      await appendAuditLog(c.env, {
        actorId: null,
        actorRole: "public",
        action: "email.preferences_updated",
        targetType: "email_list",
        targetId: row.id,
        metadata: {
          investorUpdatesOptOut: remaining.some((r) => r.list_type === "investor_updates"),
          marketingProspectsOptOut: remaining.some((r) => r.list_type === "marketing_prospects"),
        },
      }).catch(() => {});

      return c.json({
        ok: true,
        preferences: {
          investorUpdatesOptOut: remaining.some((r) => r.list_type === "investor_updates"),
          marketingProspectsOptOut: remaining.some((r) => r.list_type === "marketing_prospects"),
        },
      });
    }
  );

  return router;
}
