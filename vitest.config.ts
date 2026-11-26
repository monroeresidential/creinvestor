import path from "node:path";
import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

export default defineConfig(async () => {
  const migrationsPath = path.join(import.meta.dirname, "drizzle");
  const migrations = await readD1Migrations(migrationsPath);

  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
          },
        },
      }),
    ],
    resolve: {
      alias: {
        "@shared": path.resolve(import.meta.dirname, "src/shared"),
        "@server": path.resolve(import.meta.dirname, "src/server"),
        "@client": path.resolve(import.meta.dirname, "src/client"),
      },
    },
    test: {
      globals: false,
    },
  };
});
