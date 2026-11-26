import { Hono } from "hono";
import { z } from "zod";
import { encryptField } from "@server/crypto";
import { primaryDb } from "@server/db/primary";
import type { Env } from "@server/env";
import { appendAuditLog } from "@server/security/audit-client";
import { resolveKeyRingState } from "@server/security/keyring-runtime";
import { type AppVariables, enforceManifestPolicy } from "@server/security/policy";
import { generateOpaqueToken } from "@server/security/sessions";
import {
  ALLOWED_WEBHOOK_EVENTS,
  dispatchSignedWebhooks,
  validateWebhookTargetUrl,
} from "@server/security/webhooks";

const SUBSCRIBABLE_EVENTS = ALLOWED_WEBHOOK_EVENTS.filter((e) => e !== "webhook.test") as [
  Exclude<(typeof ALLOWED_WEBHOOK_EVENTS)[number], "webhook.test">,
  ...Array<Exclude<(typeof ALLOWED_WEBHOOK_EVENTS)[number], "webhook.test">>,
];

const createWebhookSchema = z.object({
  name: z.string().trim().min(2).max(120),
  targetUrl: z.string().trim().min(10).max(500),
  events: z.array(z.enum(SUBSCRIBABLE_EVENTS)).min(1).max(SUBSCRIBABLE_EVENTS.length),
});

const updateWebhookSchema = z.object({
  name: z.string().trim().min(2).max(120).optional(),
  targetUrl: z.string().trim().min(10).max(500).optional(),
  events: z.array(z.enum(SUBSCRIBABLE_EVENTS)).min(1).max(SUBSCRIBABLE_EVENTS.length).optional(),
  isActive: z.boolean().optional(),
});

export function createWebhookRoutes(): Hono<{ Bindings: Env; Variables: AppVariables }> {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

  router.get("/", enforceManifestPolicy("GET /api/webhooks"), async (c) => {
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT id, name, target_url, events_json, is_active, created_at, updated_at
         FROM webhooks ORDER BY created_at DESC LIMIT 100`
      )
      .all<{ events_json: string; [key: string]: unknown }>();
    return c.json({
      webhooks: results.map((r) => ({
        ...r,
        events: JSON.parse(r.events_json) as string[],
      })),
    });
  });

  router.post("/", enforceManifestPolicy("POST /api/webhooks"), async (c) => {
    const principal = c.get("principal")!;
    const parsed = createWebhookSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid webhook payload", details: parsed.error.flatten() }, 400);
    }

    const db = primaryDb(c.env.DB);
    const firm = await db
      .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
      .first<{ canonical_domain: string | null }>();
    const urlCheck = validateWebhookTargetUrl(parsed.data.targetUrl, {
      canonicalDomain: firm?.canonical_domain ?? null,
    });
    if (!urlCheck.ok) {
      return c.json({ error: urlCheck.reason }, 400);
    }

    const keyState = await resolveKeyRingState(c.env);
    if (
      keyState.status !== "ok" &&
      keyState.status !== "rotation_unregistered" &&
      keyState.status !== "rotation_pending" &&
      keyState.status !== "rotation_in_progress"
    ) {
      return c.json({ error: "Encryption key unavailable" }, 503);
    }

    const webhookId = crypto.randomUUID();
    const signingSecret = `whsec_${generateOpaqueToken()}`;
    const secretEnc = await encryptField(keyState.ring, {
      table: "webhooks",
      column: "signing_secret",
      rowId: webhookId,
      plaintext: signingSecret,
    });
    const uniqueEvents = [...new Set(parsed.data.events)];
    const nowIso = new Date().toISOString();

    await db
      .prepare(
        `INSERT INTO webhooks (
           id, name, target_url, events_json, signing_secret_enc, signing_secret_key_version,
           is_active, created_by_user_id, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?8)`
      )
      .bind(
        webhookId,
        parsed.data.name,
        urlCheck.url,
        JSON.stringify(uniqueEvents),
        secretEnc,
        keyState.ring.activeVersion,
        principal.userId,
        nowIso
      )
      .run();

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "webhook.created",
      targetType: "webhook",
      targetId: webhookId,
      metadata: { name: parsed.data.name, targetUrl: urlCheck.url, events: uniqueEvents },
    });

    // Signing secret returned ONCE on creation!
    return c.json(
      {
        ok: true,
        id: webhookId,
        targetUrl: urlCheck.url,
        events: uniqueEvents,
        signingSecret,
      },
      201
    );
  });

  router.patch("/:id", enforceManifestPolicy("PATCH /api/webhooks/:id"), async (c) => {
    const principal = c.get("principal")!;
    const id = c.req.param("id");
    const parsed = updateWebhookSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || Object.keys(parsed.data).length === 0) {
      return c.json({ error: "Invalid webhook update payload" }, 400);
    }

    const nowIso = new Date().toISOString();
    const sets: string[] = ["updated_at = ?1"];
    const binds: unknown[] = [nowIso];
    const add = (col: string, val: unknown) => {
      binds.push(val);
      sets.push(`${col} = ?${binds.length}`);
    };
    if (parsed.data.name !== undefined) add("name", parsed.data.name);
    const db = primaryDb(c.env.DB);
    if (parsed.data.targetUrl !== undefined) {
      const firm = await db
        .prepare("SELECT canonical_domain FROM firm_settings WHERE id = 'default'")
        .first<{ canonical_domain: string | null }>();
      const check = validateWebhookTargetUrl(parsed.data.targetUrl, {
        canonicalDomain: firm?.canonical_domain ?? null,
      });
      if (!check.ok) return c.json({ error: check.reason }, 400);
      add("target_url", check.url);
    }
    if (parsed.data.events !== undefined) add("events_json", JSON.stringify([...new Set(parsed.data.events)]));
    if (parsed.data.isActive !== undefined) add("is_active", parsed.data.isActive ? 1 : 0);

    binds.push(id);
    const res = await db
      .prepare(`UPDATE webhooks SET ${sets.join(", ")} WHERE id = ?${binds.length}`)
      .bind(...binds)
      .run();
    if ((res.meta?.changes ?? 0) !== 1) return c.json({ error: "Webhook not found" }, 404);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "webhook.updated",
      targetType: "webhook",
      targetId: id,
      metadata: { fields: Object.keys(parsed.data) },
    });

    return c.json({ ok: true });
  });

  router.delete("/:id", enforceManifestPolicy("DELETE /api/webhooks/:id"), async (c) => {
    const principal = c.get("principal")!;
    const id = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const res = await db.prepare("DELETE FROM webhooks WHERE id = ?1").bind(id).run();
    if ((res.meta?.changes ?? 0) === 0) return c.json({ error: "Webhook not found" }, 404);

    await appendAuditLog(c.env, {
      actorId: principal.userId,
      actorRole: principal.role,
      action: "webhook.deleted",
      targetType: "webhook",
      targetId: id,
      metadata: null,
    });

    return c.json({ ok: true });
  });

  router.post("/:id/test", enforceManifestPolicy("POST /api/webhooks/:id/test"), async (c) => {
    const id = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const existing = await db
      .prepare("SELECT id, is_active FROM webhooks WHERE id = ?1")
      .bind(id)
      .first<{ id: string; is_active: number }>();
    if (!existing) return c.json({ error: "Webhook not found" }, 404);
    if (existing.is_active !== 1) return c.json({ error: "Webhook is disabled" }, 400);

    const outcomes = await dispatchSignedWebhooks(
      c.env,
      db,
      "webhook.test",
      { ping: true, webhookId: id },
      { onlyWebhookId: id }
    );
    return c.json({ ok: true, outcome: outcomes[0] ?? null });
  });

  router.get("/:id/deliveries", enforceManifestPolicy("GET /api/webhooks/:id/deliveries"), async (c) => {
    const id = c.req.param("id");
    const db = primaryDb(c.env.DB);
    const { results } = await db
      .prepare(
        `SELECT id, event_type, status, http_status, error_message, delivered_at
         FROM webhook_deliveries
         WHERE webhook_id = ?1
         ORDER BY delivered_at DESC LIMIT 50`
      )
      .bind(id)
      .all();
    return c.json({ deliveries: results });
  });

  return router;
}
