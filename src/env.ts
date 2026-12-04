import type { StoreRoom } from "./store-room.ts";

/** Worker bindings, variables and secrets (see wrangler.toml). */
export interface Env {
  STORE_ROOM: DurableObjectNamespace<StoreRoom>;
  DB: D1Database;
  ENROLL_LIMITER: RateLimit;
  AUTH_FAIL_LIMITER: RateLimit;
  CLAIM_LIMITER: RateLimit;
  PREAUTH_LIMITER: RateLimit;

  // Secrets
  STORE_ID_SECRET: string;
  ADMIN_TOKEN?: string;

  // Variables (strings, as Wrangler passes them)
  MIN_POS_PROTO: string;
  MIN_APP_PROTO: string;
  MIN_POS_VERSION: string;
  MIN_APP_VERSION: string;
  ENROLL_DAILY_CAP_DEFAULT: string;
  OFFLINE_AFTER_MS: string;
  POS_REPLY_TIMEOUT_MS: string;
  CONNECT_THROTTLE_MS: string;
  /** Comma-separated browser origins allowed by CORS (the native app shells). */
  APP_ORIGINS: string;
  PAIR_TTL_MS: string;
  ATTEMPT_DEADLINE_MS: string;
  FINISH_POLL_MS: string;
  // Optional overrides of the per-socket POS limits (LIMITS in shared/protocol.ts); tests use them.
  POS_REQUESTS_PER_MIN?: string;
  PAIR_OPEN_BURST?: string;
  PAIR_OPEN_REFILL_MS?: string;
  POS_BAN_MS?: string;
}

export const PRODUCT_NAMES: ReadonlyMap<string, string> = new Map([
  ["flocafe", "FloCafe"],
  ["floretail", "FloRetail"],
  ["flosalon", "FloSalon"],
]);

export function intVar(value: string | undefined, fallback: number): number {
  const n = Number.parseInt(value ?? "", 10);
  return Number.isFinite(n) ? n : fallback;
}
