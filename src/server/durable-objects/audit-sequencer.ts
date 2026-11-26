import { DurableObject } from "cloudflare:workers";
import type { Env } from "@server/env";

/**
 * Singleton SQLite-backed Durable Object that serializes audit-log chain appends
 * so concurrent writes (e.g., K-1 downloads) never fork the HMAC hash chain.
 * Commit 3 implements chained append and rotation checkpoints.
 */
export class AuditSequencer extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return Response.json({ status: "ok", durableObject: "AuditSequencer" });
    }
    return new Response("Not Found", { status: 404 });
  }
}
