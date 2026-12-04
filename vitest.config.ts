import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          // Test-only: the reference POS uses node:crypto. The deployed Worker does not need it.
          compatibilityFlags: ["nodejs_compat"],
          bindings: {
            TEST_MIGRATIONS: migrations,
            STORE_ID_SECRET: "test-store-id-secret",
            ADMIN_TOKEN: "test-admin-token",
            // Short windows so liveness tests run in well under a second.
            OFFLINE_AFTER_MS: "600",
            POS_REPLY_TIMEOUT_MS: "300",
            CONNECT_THROTTLE_MS: "400",
            // Long enough that no test races them; tests age rows with expireSession/expireAttempt.
            PAIR_TTL_MS: "60000",
            ATTEMPT_DEADLINE_MS: "60000",
            FINISH_POLL_MS: "400",
            // Tests open many sessions on one socket (the 11-phone tests); the limit test sends more than this.
            PAIR_OPEN_BURST: "20",
            MIN_POS_PROTO: "1",
            MIN_POS_VERSION: "1.0.0",
          },
        },
      }),
    ],
    test: {
      setupFiles: ["./test/setup.ts"],
    },
  };
});
