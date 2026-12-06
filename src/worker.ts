import { LIMITS, PROTO, parseCredential, parseDeviceToken, type EnrollReply } from "../shared/protocol.ts";
import { QUERY_KEYS, isB64uLen, isPubkeyB64u, normalizeCode } from "../shared/transcript.ts";
import { mintStoreId, randomBase64Url, secretsMatch, sha256Hex, verifyStoreId } from "./crypto.ts";
import { intVar, PRODUCT_NAMES, type Env } from "./env.ts";
import { BASE_HEADERS, errorResponse, json, toResponse } from "./http.ts";

export { StoreRoom } from "./store-room.ts";

/**
 * Normalizes a client IP for per-IP rate-limit keys. IPv6 addresses are masked to `/64` so a single
 * subnet cannot rotate host bits to bypass limits; IPv4-mapped IPv6 (`::ffff:a.b.c.d`) keeps its IPv4.
 */
export function normalizeIpKey(raw: string): string {
  const s = raw.trim().toLowerCase().split("%")[0] ?? "";
  if (!s) return "unknown";
  if (!s.includes(":")) return s;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) return mapped[1]!;
  // Expand RFC 4291 compressed IPv6 (including trailing IPv4 notation) into 8 16-bit hextets.
  const parts = s.split("::");
  if (parts.length > 2) return s;
  const expandSide = (side: string): string[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: string[] = [];
    for (const tok of tokens) {
      if (tok.includes(".")) {
        const octets = tok.split(".").map((n) => Number(n));
        if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
        out.push(((octets[0]! << 8) | octets[1]!).toString(16).padStart(4, "0"));
        out.push(((octets[2]! << 8) | octets[3]!).toString(16).padStart(4, "0"));
      } else if (/^[0-9a-f]{1,4}$/.test(tok)) {
        out.push(tok.padStart(4, "0"));
      } else {
        return null;
      }
    }
    return out;
  };
  const left = expandSide(parts[0]!);
  const right = parts.length === 2 ? expandSide(parts[1]!) : [];
  if (!left || !right) return s;
  const fill = 8 - left.length - right.length;
  if (parts.length === 2 ? fill < 1 : fill !== 0) return s;
  const hextets = [...left, ...Array.from({ length: fill }, () => "0000"), ...right];
  // ::ffff:0:0/96 written in pure hex (e.g. ::ffff:c000:0201) maps to IPv4.
  if (hextets.slice(0, 5).every((h) => h === "0000") && hextets[5] === "ffff") {
    const hi = Number.parseInt(hextets[6]!, 16);
    const lo = Number.parseInt(hextets[7]!, 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return `${hextets[0]}:${hextets[1]}:${hextets[2]}:${hextets[3]}::/64`;
}

function clientIp(request: Request): string {
  return normalizeIpKey(request.headers.get("CF-Connecting-IP") ?? "");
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

/** Per-IP brake before a Durable Object is called, scoped by traffic class so pairing floods cannot starve POS reconnects or reports. */
async function preAuthLimited(env: Env, request: Request, scope: "pos" | "pair" | "api"): Promise<boolean> {
  const { success } = await env.PREAUTH_LIMITER.limit({ key: `${scope}:${clientIp(request)}` });
  return !success;
}

function tooMany(): Response {
  return errorResponse("rate_limited", "Too many requests", 429, {}, { "Retry-After": "60" });
}

/**
 * Reads a body as text, stopping at `max` bytes: a chunked upload with no Content-Length is never
 * read past the limit. Returns null when it is over.
 */
async function readCapped(request: Request, max: number): Promise<string | null> {
  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (declared > max) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return new TextDecoder().decode(all);
}

/**
 * Non-browser POST routes (`/v1/enroll`, `/v1/admin/block`) reject browser `Origin` headers and
 * require `Content-Type: application/json`, preventing `no-cors` simple-request CSRF from webpages.
 */
function requireJsonNonBrowser(request: Request): Response | null {
  if (request.headers.has("Origin")) {
    return errorResponse("bad_request", "Cross-origin requests are not allowed", 403);
  }
  const ct = request.headers.get("Content-Type") ?? "";
  if (!/^application\/json\b/i.test(ct.trim())) {
    return errorResponse("bad_request", "Content-Type must be application/json", 415);
  }
  return null;
}

function updateRequired(env: Env, product?: string): Response {
  const appName = (product && PRODUCT_NAMES.get(product)) || "FloCafe";
  return errorResponse("pos_update_required", `Please update ${appName}`, 426, {
    min_version: env.MIN_POS_VERSION,
  });
}

function utcDay(now: number): string {
  return new Date(now).toISOString().slice(0, 10);
}

async function handleEnroll(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return errorResponse("bad_request", "POST only", 405, {}, { Allow: "POST" });
  const guard = requireJsonNonBrowser(request);
  if (guard) return guard;
  const { success } = await env.ENROLL_LIMITER.limit({ key: clientIp(request) });
  if (!success) return tooMany();

  const body = await readBody(request);
  if (body instanceof Response) return body;
  const { proto, product, app_version: appVersion, name } = body;
  if (typeof proto !== "number" || !Number.isInteger(proto)) return errorResponse("bad_request", "Invalid proto", 400);
  if (typeof product !== "string" || !PRODUCT_NAMES.has(product)) return errorResponse("bad_request", "Unknown product", 400);
  if (typeof appVersion !== "string" || appVersion.length === 0 || appVersion.length > 32) {
    return errorResponse("bad_request", "Invalid app_version", 400);
  }
  if (typeof name !== "string" || name.length > 80) return errorResponse("bad_request", "Invalid name", 400);
  if (proto < intVar(env.MIN_POS_PROTO, 1)) return updateRequired(env, product);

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
  try {
    await env.STORE_ROOM.getByName(storeId).init(storeId, await sha256Hex(secret), product, now, name);
    await env.DB.prepare("INSERT INTO stores (store_id, product, created_at, app_version) VALUES (?1, ?2, ?3, ?4)")
      .bind(storeId, product, now, appVersion)
      .run();
  } catch (e) {
    // Refund the daily-cap slot on partial failure.
    await env.DB.prepare("UPDATE enroll_counts SET n = MAX(0, n - 1) WHERE day = ?1")
      .bind(day)
      .run()
      .catch(() => undefined);
    throw e;
  }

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

  if (await preAuthLimited(env, request, "pos")) return tooMany();
  const response = await env.STORE_ROOM.getByName(cred.storeId).fetch(request);
  if (response.status === 401 && (await authFailLimited(env, request))) return tooMany();
  return response;
}

async function handleAdminBlock(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return errorResponse("bad_request", "POST only", 405, {}, { Allow: "POST" });
  if (!env.ADMIN_TOKEN) return errorResponse("not_found", "Not found", 404);
  const guard = requireJsonNonBrowser(request);
  if (guard) return guard;
  const token = bearer(request);
  if (!token || !(await secretsMatch(token, env.ADMIN_TOKEN))) {
    return (await authFailLimited(env, request)) ? tooMany() : errorResponse("unauthorized", "Unauthorized", 401);
  }
  const body = await readBody(request);
  if (body instanceof Response) return body;
  const storeId = body.store_id;
  const blocked = body.blocked;
  if (typeof storeId !== "string" || typeof blocked !== "boolean") return errorResponse("bad_request", "Invalid body", 400);
  if (!(await verifyStoreId(env.STORE_ID_SECRET, storeId))) return errorResponse("not_found", "Unknown store", 404);
  const known = await env.STORE_ROOM.getByName(storeId).setBlocked(blocked);
  if (!known) return errorResponse("not_found", "Unknown store", 404);
  await env.DB.prepare("UPDATE stores SET status = ?1 WHERE store_id = ?2")
    .bind(blocked ? "blocked" : "active", storeId)
    .run();
  return json({ store_id: storeId, blocked });
}

// ---- phone HTTP API (/api/*) ----

const CORS_HEADERS = "Authorization, Content-Type, X-Flo-Proto, X-Flo-Rid";

function allowedOrigin(request: Request, env: Env): string | null {
  const origin = request.headers.get("Origin");
  if (!origin) return null;
  return (env.APP_ORIGINS ?? "")
    .split(",")
    .map((o) => o.trim())
    .includes(origin)
    ? origin
    : null;
}

/** Adds CORS headers for the app shells only. No wildcard, ever. */
function withCors(request: Request, env: Env, res: Response): Response {
  const origin = allowedOrigin(request, env);
  const headers = new Headers(res.headers);
  headers.append("Vary", "Origin");
  if (origin) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Expose-Headers", "Retry-After");
  }
  return new Response(res.body, { status: res.status, headers });
}

function preflight(request: Request, env: Env): Response {
  const origin = allowedOrigin(request, env);
  if (!origin) return new Response(null, { status: 403, headers: { ...BASE_HEADERS, Vary: "Origin" } });
  return new Response(null, {
    status: 204,
    headers: {
      ...BASE_HEADERS,
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": CORS_HEADERS,
      "Access-Control-Max-Age": "600",
      Vary: "Origin",
    },
  });
}

const uniform404 = () => errorResponse("pair_unavailable", "This code is not valid. Ask for a new one.", 404);

type Body = Record<string, unknown>;

/** Reads a JSON object of at most 4 KiB. Returns an error Response instead of a body when it is not one. */
async function readBody(request: Request): Promise<Body | Response> {
  const text = await readCapped(request, LIMITS.maxBodyBytes);
  if (text === null) return errorResponse("payload_too_large", "Request body too large", 413);
  try {
    const data: unknown = JSON.parse(text);
    if (typeof data === "object" && data !== null && !Array.isArray(data)) return data as Body;
  } catch {
    // fall through
  }
  return errorResponse("bad_request", "Invalid body", 400);
}

/** Validated phone identity fields shared by redeem and claim. */
function deviceFields(b: Body): { deviceName: string; platform: string; appVersion: string } | null {
  const { device_name: n, platform: p, app_version: v } = b;
  if (typeof n !== "string" || !/^[^\u0000-\u001f\u007f]{1,64}$/.test(n)) return null;
  if (typeof p !== "string" || !/^[a-z]{2,16}$/.test(p)) return null;
  if (typeof v !== "string" || v.length === 0 || v.length > 32) return null;
  return { deviceName: n, platform: p, appVersion: v };
}

async function pairingRoute(name: string, request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return errorResponse("bad_request", "POST only", 405, {}, { Allow: "POST" });
  if (name === "claim") {
    const { success } = await env.CLAIM_LIMITER.limit({ key: clientIp(request) });
    if (!success) return tooMany();
  }
  const b = await readBody(request);
  if (b instanceof Response) return b;
  const bad = () => errorResponse("bad_request", "Invalid body", 400);

  switch (name) {
    case "redeem": {
      const d = deviceFields(b);
      if (!d || typeof b.store_id !== "string" || !isB64uLen(b.p, 16)) return bad();
      if (!(await verifyStoreId(env.STORE_ID_SECRET, b.store_id))) return uniform404();
      if (await preAuthLimited(env, request, "pair")) return tooMany();
      return toResponse(await env.STORE_ROOM.getByName(b.store_id).redeem({ p: b.p, ...d }));
    }
    case "claim": {
      const d = deviceFields(b);
      if (!d || typeof b.code !== "string") return bad();
      const code = normalizeCode(b.code);
      if (!code) return uniform404();
      const codeHash = await sha256Hex(code);
      // The hash keeps codes out of D1 logs; a miss, an expired or a burned code all look the same.
      const row = await env.DB.prepare("SELECT store_id, expires_at FROM pairing_codes WHERE code_hash = ?1")
        .bind(codeHash)
        .first<{ store_id: string; expires_at: number }>();
      if (!row || row.expires_at <= Date.now()) return uniform404();
      return toResponse(await env.STORE_ROOM.getByName(row.store_id).claim({ codeHash, ...d }));
    }
    case "reveal":
    case "finish": {
      const id = b.attempt_id;
      if (typeof id !== "string" || !/^[0-9a-f]{40}$/.test(id) || !isB64uLen(b.attempt_secret, 32)) return bad();
      const storeId = id.slice(0, 24);
      if (!(await verifyStoreId(env.STORE_ID_SECRET, storeId))) return uniform404();
      if (name === "finish") {
        if (await preAuthLimited(env, request, "pair")) return tooMany();
        return toResponse(await env.STORE_ROOM.getByName(storeId).finish({ attemptId: id, attemptSecret: b.attempt_secret }));
      }
      if (!isPubkeyB64u(b.pka) || !isB64uLen(b.na, 16)) return bad();
      if (await preAuthLimited(env, request, "pair")) return tooMany();
      return toResponse(await env.STORE_ROOM.getByName(storeId).reveal({ attemptId: id, attemptSecret: b.attempt_secret, pka: b.pka, na: b.na }));
    }
    default:
      return errorResponse("not_found", "Not found", 404);
  }
}

/** `view` is required; every other field is optional. Shapes only: the POS applies its own allow-list. */
const QUERY_SHAPE: Record<(typeof QUERY_KEYS)[number], RegExp> = {
  view: /^[a-z0-9_]{1,32}$/,
  date: /^\d{4}-\d{2}-\d{2}$/,
  from: /^\d{4}-\d{2}-\d{2}$/,
  to: /^\d{4}-\d{2}-\d{2}$/,
  range: /^[a-z0-9_-]{1,16}$/,
  group_by: /^[a-z0-9_]{1,32}$/,
  sort_by: /^[a-z0-9_]{1,32}$/,
  limit: /^\d{1,3}$/,
};

/** Known keys only; a repeated key, an empty value or a bad shape is a 400. Unknown keys are ignored everywhere. */
function parseReportQuery(url: URL): Record<string, string | number> | null {
  const query: Record<string, string | number> = {};
  for (const key of QUERY_KEYS) {
    const all = url.searchParams.getAll(key);
    if (all.length === 0) continue;
    const v = all[0]!;
    if (all.length > 1 || !QUERY_SHAPE[key].test(v)) return null;
    query[key] = key === "limit" ? Number(v) : v;
  }
  return query.view === undefined ? null : query;
}

const STORE_ROUTE_ALLOW: ReadonlyMap<string, string> = new Map([
  ["summary", "GET"],
  ["device", "DELETE"],
  ["live/report", "GET"],
]);

async function storesRoute(storeId: string, rest: string, request: Request, env: Env): Promise<Response> {
  const token = bearer(request) ?? "";
  const t = parseDeviceToken(token);
  const deny = async () => ((await authFailLimited(env, request)) ? tooMany() : errorResponse("unauthorized", "Invalid token", 401));
  // The path's store must be the token's store, and a forged id never reaches a Durable Object.
  if (!t || t.storeId !== storeId || !(await verifyStoreId(env.STORE_ID_SECRET, storeId))) return deny();

  const expectedMethod = STORE_ROUTE_ALLOW.get(rest);
  if (!expectedMethod) return errorResponse("not_found", "Not found", 404);
  if (request.method !== expectedMethod) {
    return errorResponse("bad_request", "Method not allowed", 405, {}, { Allow: expectedMethod });
  }

  let reportArgs: { rid: string; query: Record<string, string | number> } | null = null;
  if (rest === "live/report") {
    const url = new URL(request.url);
    const rid = request.headers.get("X-Flo-Rid");
    const query = parseReportQuery(url);
    if (!isB64uLen(rid, 16) || !query) return errorResponse("bad_request", "Invalid report request", 400);
    reportArgs = { rid, query };
  }

  // A well-formed fake token for a real store must not reach its Durable Object without limit.
  if (await preAuthLimited(env, request, "api")) return tooMany();
  const stub = env.STORE_ROOM.getByName(storeId);

  let result: Response;
  if (rest === "summary") {
    result = toResponse(await stub.summary(token));
  } else if (rest === "device") {
    result = toResponse(await stub.unpair(token));
  } else {
    result = toResponse(await stub.report(token, reportArgs!.rid, reportArgs!.query));
  }
  if ((result.status === 401 || result.status === 403) && (await authFailLimited(env, request))) return tooMany();
  return result;
}

async function handleApi(request: Request, env: Env, pathname: string): Promise<Response> {
  // Every API call names its protocol. A missing or old value means "update the app" (no compatibility mode).
  const protoHeader = request.headers.get("X-Flo-Proto");
  const proto = protoHeader !== null && /^\d{1,4}$/.test(protoHeader) ? Number(protoHeader) : 0;
  if (proto < intVar(env.MIN_APP_PROTO, 1)) {
    return errorResponse("app_update_required", "Please update RevFlo", 426, { min_version: env.MIN_APP_VERSION });
  }
  // Reject non-canonical multi-slash or trailing-slash paths so `/api/pairing/*` WAF prefixes cannot be bypassed.
  if (pathname.includes("//") || pathname.endsWith("/")) return errorResponse("not_found", "Not found", 404);
  const parts = pathname.slice(1).split("/"); // ["api", ...]
  if (parts[1] === "pairing" && parts.length === 3) return pairingRoute(parts[2]!, request, env);
  if (parts[1] === "stores" && parts.length >= 4 && /^[0-9a-f]{24}$/.test(parts[2]!)) {
    return storesRoute(parts[2]!, parts.slice(3).join("/"), request, env);
  }
  return errorResponse("not_found", "Not found", 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/healthz") return json({ ok: true, proto: PROTO });
    if (pathname.startsWith("/api/")) {
      if (request.method === "OPTIONS") return preflight(request, env);
      if (!env.STORE_ID_SECRET) return withCors(request, env, errorResponse("internal", "Server misconfigured", 500));
      try {
        return withCors(request, env, await handleApi(request, env, pathname));
      } catch {
        return withCors(request, env, errorResponse("internal", "Internal server error", 500));
      }
    }
    if (!env.STORE_ID_SECRET) return errorResponse("internal", "Server misconfigured", 500);
    try {
      switch (pathname) {
        case "/v1/enroll":
          return await handleEnroll(request, env);
        case "/v1/pos/connect":
          return await handlePosConnect(request, env);
        case "/v1/admin/block":
          return await handleAdminBlock(request, env);
        default:
          return errorResponse("not_found", "Not found", 404);
      }
    } catch {
      return errorResponse("internal", "Internal server error", 500);
    }
  },
} satisfies ExportedHandler<Env>;
