import type { MiddlewareHandler } from "hono";
import { CONTENT_SECURITY_POLICY, SECURITY_HEADERS } from "@shared/security-headers";
import type { Env } from "@server/env";

const DEV_CONTENT_SECURITY_POLICY = CONTENT_SECURITY_POLICY.replace(
  "style-src 'self'",
  "style-src 'self' 'unsafe-inline'"
);

function isViteDevServer(): boolean {
  return (
    typeof import.meta !== "undefined" &&
    typeof import.meta.env !== "undefined" &&
    import.meta.env.MODE === "development"
  );
}

export function applySecurityHeaders(headers: Headers, isApi: boolean): void {
  const devMode = isViteDevServer();
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(key)) {
      headers.set(
        key,
        devMode && key === "Content-Security-Policy" ? DEV_CONTENT_SECURITY_POLICY : value
      );
    }
  }
  if (isApi && !headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
}

export const securityHeadersMiddleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  await next();
  const isApi = new URL(c.req.url).pathname.startsWith("/api/");
  applySecurityHeaders(c.res.headers, isApi);
};
