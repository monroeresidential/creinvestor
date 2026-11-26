import { Hono } from "hono";
import type { EmailQueueMessage, Env } from "@server/env";
import { applySecurityHeaders, securityHeadersMiddleware } from "@server/middleware/security-headers";

export { SecurityLimiter } from "@server/durable-objects/security-limiter";
export { AuditSequencer } from "@server/durable-objects/audit-sequencer";

export const app = new Hono<{ Bindings: Env }>();

app.use("*", securityHeadersMiddleware);

app.get("/.well-known/security.txt", () => {
  // Returns 404 until the sponsor configures a real security contact in Firm Settings (Commit 3).
  return new Response("Not Found", {
    status: 404,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
});

app.get("/api/health", async (c) => {
  try {
    const row = await c.env.DB.prepare(
      "SELECT value FROM system_meta WHERE key = ?1"
    )
      .bind("schema_version")
      .first<{ value: string }>();

    return c.json({
      status: "ok",
      app: "creinvestor",
      database: "ok",
      schemaVersion: row?.value ?? "uninitialized",
    });
  } catch {
    return c.json(
      {
        status: "degraded",
        app: "creinvestor",
        database: "error",
      },
      503
    );
  }
});

app.all("/api/*", (c) => {
  return c.json({ error: "Not found" }, 404);
});

app.all("*", async (c) => {
  if (c.env.ASSETS) {
    const assetResponse = await c.env.ASSETS.fetch(c.req.raw);
    const response = new Response(assetResponse.body, assetResponse);
    applySecurityHeaders(response.headers, false);
    return response;
  }

  return c.text("Not Found", 404);
});

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },

  async queue(batch: MessageBatch<EmailQueueMessage>, _env: Env): Promise<void> {
    // Commit 5 implements investor update & notification fan-out with error classification.
    for (const message of batch.messages) {
      message.ack();
    }
  },

  async scheduled(_controller: ScheduledController, _env: Env, _ctx: ExecutionContext): Promise<void> {
    // Commits 3-6 implement audit anchoring, session/challenge cleanup, deferred email retry, and D1 backups.
  },

  async email(_message: ForwardableEmailMessage, _env: Env, _ctx: ExecutionContext): Promise<void> {
    // Commit 7 implements inbound reply subdomain ingestion into CRM activity timeline.
  },
} satisfies ExportedHandler<Env, EmailQueueMessage>;
