import { DurableObject } from "cloudflare:workers";
import type { Env } from "@server/env";

/**
 * SQLite-backed Durable Object sharded per rate-limit key / challenge key.
 * Commit 3 implements sliding-window progressive delays and ephemeral WebAuthn/OTP challenges.
 */
export class SecurityLimiter extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return Response.json({ status: "ok", durableObject: "SecurityLimiter" });
    }
    return new Response("Not Found", { status: 404 });
  }
}
