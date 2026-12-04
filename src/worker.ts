import { PROTO, parseCredential, type EnrollReply } from "../shared/protocol.ts";
import { mintStoreId, randomBase64Url, secretsMatch, sha256Hex, verifyStoreId } from "./crypto.ts";
import { intVar, type Env } from "./env.ts";
import { errorResponse, json } from "./http.ts";

export { StoreRoom } from "./store-room.ts";

const MAX_BODY_BYTES = 4096;
const PRODUCTS = new Set(["flocafe", "floretail", "flosalon"]);

function clientIp(request: Request): string {
  return request.headers.get("CF-Connecting-IP") ?? "unknown";
}

function bearer(request: Request): string | null {
  const h = request.headers.get("Authorization");
  if (!h || !h.startsWith("Bearer ")) return null;
  return h.slice(7).trim();
}

/** Counts a failed authentication against the caller's IP; true when over the limit. */
async function authFailLimited(env: Env, request: Request): Promise<boolean> {
  const { success } = await env.AUTH_FAIL_LIMITER.limit({ key: clientIp(request) });
  return !success;
}

function tooMany(): Response {
  return errorResponse("rate_limited", "Too many requests", 429, {}, { "Retry-After": "60" });
}

async function readSmallJson(request: Request): Promise<Record<string, unknown> | null> {
  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (declared > MAX_BODY_BYTES) return null;
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return null;
  try {
    const data: unknown = JSON.parse(text);
    return typeof data === "object" && data !== null && !Array.isArray(data) ? (data as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function updateRequired(env: Env): Response {
  return errorResponse("pos_update_required", "Please update FloCafe", 426, {
    min_version: env.MIN_POS_VERSION,
  });
}

function utcDay(now: number): string {
  return new Date(now).toISOString().slice(0, 10);
}

async function handleEnroll(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return errorResponse("bad_request", "POST only", 405, {}, { Allow: "POST" });
  const { success } = await env.ENROLL_LIMITER.limit({ key: clientIp(request) });
  if (!success) return tooMany();

  const body = await readSmallJson(request);
  if (!body) return errorResponse("bad_request", "Invalid body", 400);
  const { proto, product, app_version: appVersion, name } = body;
  if (typeof proto !== "number" || !Number.isInteger(proto)) return errorResponse("bad_request", "Invalid proto", 400);
  if (typeof product !== "string" || !PRODUCTS.has(product)) return errorResponse("bad_request", "Unknown product", 400);
  if (typeof appVersion !== "string" || appVersion.length === 0 || appVersion.length > 32) {
    return errorResponse("bad_request", "Invalid app_version", 400);
  }
  if (typeof name !== "string" || name.length > 80) return errorResponse("bad_request", "Invalid name", 400);
  if (proto < intVar(env.MIN_POS_PROTO, 1)) return updateRequired(env);

  // Global daily cap, read from D1 so the owner can change it without a deploy.
  const now = Date.now();
  const day = utcDay(now);
  const capRow = await env.DB.prepare("SELECT v FROM settings WHERE k = 'enroll_daily_cap'").first<{ v: string }>();
  const cap = intVar(capRow?.v, intVar(env.ENROLL_DAILY_CAP_DEFAULT, 500));
  const counted =
    cap > 0
      ? await env.DB.prepare(
          "INSERT INTO enroll_counts (day, n) VALUES (?1, 1) ON CONFLICT(day) DO UPDATE SET n = n + 1 WHERE n < ?2 RETURNING n",
        )
          .bind(day, cap)
          .first<{ n: number }>()
      : null;
  if (!counted) {
    const secondsLeft = Math.max(60, Math.ceil((Date.parse(day) + 86_400_000 - now) / 1000));
    return errorResponse(
      "enrol_capped",
      "New store enrolment is busy. Please try again later.",
      503,
      {},
      { "Retry-After": String(secondsLeft) },
    );
  }

  const storeId = await mintStoreId(env.STORE_ID_SECRET);
  const secret = randomBase64Url(32);
  await env.STORE_ROOM.getByName(storeId).init(storeId, await sha256Hex(secret), product, now);
  await env.DB.prepare("INSERT INTO stores (store_id, product, created_at, app_version) VALUES (?1, ?2, ?3, ?4)")
    .bind(storeId, product, now, appVersion)
    .run();

  const reply: EnrollReply = { store_id: storeId, credential: `flo_cn_${storeId}_${secret}` };
  return json(reply, 201);
}

async function handlePosConnect(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") return errorResponse("bad_request", "GET only", 405, {}, { Allow: "GET" });
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return errorResponse("bad_request", "WebSocket upgrade required", 400);
  }

  const protoParam = new URL(request.url).searchParams.get("proto");
  const proto = protoParam !== null && /^\d{1,4}$/.test(protoParam) ? Number(protoParam) : null;
  if (proto === null) return errorResponse("bad_request", "Missing proto", 400);
  if (proto < intVar(env.MIN_POS_PROTO, 1)) return updateRequired(env);

  const cred = parseCredential(bearer(request) ?? "");
  if (!cred) return (await authFailLimited(env, request)) ? tooMany() : errorResponse("unauthorized", "Invalid credential", 401);
  // Forged ids are rejected here, before any Durable Object is addressed.
  if (!(await verifyStoreId(env.STORE_ID_SECRET, cred.storeId))) {
    return (await authFailLimited(env, request)) ? tooMany() : errorResponse("not_found", "Unknown store", 404);
  }

  const response = await env.STORE_ROOM.getByName(cred.storeId).fetch(request);
  if (response.status === 401 && (await authFailLimited(env, request))) return tooMany();
  return response;
}

async function handleAdminBlock(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return errorResponse("bad_request", "POST only", 405, {}, { Allow: "POST" });
  if (!env.ADMIN_TOKEN) return errorResponse("not_found", "Not found", 404);
  const token = bearer(request);
  if (!token || !(await secretsMatch(token, env.ADMIN_TOKEN))) {
    return (await authFailLimited(env, request)) ? tooMany() : errorResponse("unauthorized", "Unauthorized", 401);
  }
  const body = await readSmallJson(request);
  const storeId = body?.store_id;
  const blocked = body?.blocked;
  if (typeof storeId !== "string" || typeof blocked !== "boolean") return errorResponse("bad_request", "Invalid body", 400);
  if (!(await verifyStoreId(env.STORE_ID_SECRET, storeId))) return errorResponse("not_found", "Unknown store", 404);
  const known = await env.STORE_ROOM.getByName(storeId).setBlocked(blocked);
  if (!known) return errorResponse("not_found", "Unknown store", 404);
  await env.DB.prepare("UPDATE stores SET status = ?1 WHERE store_id = ?2")
    .bind(blocked ? "blocked" : "active", storeId)
    .run();
  return json({ store_id: storeId, blocked });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);
    switch (pathname) {
      case "/healthz":
        return json({ ok: true, proto: PROTO });
      case "/v1/enroll":
        return handleEnroll(request, env);
      case "/v1/pos/connect":
        return handlePosConnect(request, env);
      case "/v1/admin/block":
        return handleAdminBlock(request, env);
      default:
        return errorResponse("not_found", "Not found", 404);
    }
  },
} satisfies ExportedHandler<Env>;
