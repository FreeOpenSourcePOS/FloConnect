import { DurableObject } from "cloudflare:workers";
import {
  CloseCode,
  MAX_FRAME_BYTES,
  PING_TEXT,
  PONG_TEXT,
  fail,
  ok,
  parseCredential,
  parseFrame,
  type ErrorBody,
  type HelloReply,
  type Reply,
  type Request as WireRequest,
  type StoreProfile,
} from "../shared/protocol.ts";
import { safeEqual, sha256Hex } from "./crypto.ts";
import { intVar, type Env } from "./env.ts";
import { errorResponse } from "./http.ts";

/** Kept on each socket across hibernation. */
interface SocketState {
  proto: number;
  connected_at: number;
  /** True once a valid `hello` arrived. Only such a socket counts as online. */
  hello: boolean;
  /** True once the server decided to drop this socket (replaced, timed out, blocked). */
  dead: boolean;
}

export type RequestResult = { ok: true; payload: unknown } | { ok: false; error: ErrorBody };

interface Pending {
  ws: WebSocket;
  resolve: (r: RequestResult) => void;
  timer: ReturnType<typeof setTimeout>;
}

const MAX_IN_FLIGHT = 4;

/**
 * One Durable Object per store. It holds the POS socket with the hibernation
 * API, so it accrues no duration while idle. No alarms and no background timers:
 * the only timer is the 15 s reply timeout while a request is in flight.
 */
export class StoreRoom extends DurableObject<Env> {
  private pending = new Map<string, Pending>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)");
      ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS profile (id INTEGER PRIMARY KEY CHECK(id = 1), json TEXT, updated_at INTEGER)",
      );
    });
    // Answered by the runtime without waking this object. The POS sends the text "ping" every 30 s.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair(PING_TEXT, PONG_TEXT));
  }

  // ---- storage helpers ----

  private getMeta(k: string): string | null {
    const rows = this.ctx.storage.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = ?", k).toArray();
    return rows[0]?.v ?? null;
  }

  private setMeta(k: string, v: string): void {
    this.ctx.storage.sql.exec("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v);
  }

  // ---- RPC (called by the Worker, never by clients) ----

  /** Stores the credential hash. Called once by enrolment. */
  async init(storeId: string, credHash: string, product: string, now: number): Promise<void> {
    if (this.getMeta("cred_hash")) throw new Error("already initialised");
    this.setMeta("store_id", storeId);
    this.setMeta("cred_hash", credHash);
    this.setMeta("product", product);
    this.setMeta("created_at", String(now));
  }

  /** Blocks or unblocks the store. Returns false if the store was never enrolled. */
  async setBlocked(blocked: boolean): Promise<boolean> {
    if (!this.getMeta("cred_hash")) return false;
    this.setMeta("blocked", blocked ? "1" : "0");
    if (blocked) {
      for (const ws of this.ctx.getWebSockets()) this.drop(ws, CloseCode.Blocked, "blocked");
    }
    return true;
  }

  /** `relay_connected` only if a helloed socket answered a ping within the offline window. */
  async connection(): Promise<"relay_connected" | "store_offline"> {
    return this.liveSocket() ? "relay_connected" : "store_offline";
  }

  /** Sends a request to the POS and waits for its reply (15 s). Used by the report relay (M3). */
  async request(type: string, payload: unknown): Promise<RequestResult> {
    const ws = this.liveSocket();
    if (!ws) return { ok: false, error: { code: "store_offline", message: "Store is offline", status: 503 } };
    if (this.pending.size >= MAX_IN_FLIGHT) {
      return { ok: false, error: { code: "busy", message: "Too many requests in flight", status: 429 } };
    }
    const id = crypto.randomUUID();
    const timeoutMs = intVar(this.env.POS_REPLY_TIMEOUT_MS, 15_000);
    const result = new Promise<RequestResult>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        // Half-open socket: drop it so the next request gets an immediate store_offline.
        this.drop(ws, CloseCode.PosTimeout, "pos timeout");
        resolve({ ok: false, error: { code: "pos_timeout", message: "The POS did not answer", status: 504 } });
      }, timeoutMs);
      this.pending.set(id, { ws, resolve, timer });
    });
    const frame: WireRequest = { v: 1, id, type, payload };
    try {
      ws.send(JSON.stringify(frame));
    } catch {
      this.settle(id, { ok: false, error: { code: "store_offline", message: "Store is offline", status: 503 } });
    }
    return result;
  }

  // ---- WebSocket upgrade ----

  override async fetch(request: Request): Promise<Response> {
    const cred = parseCredential(request.headers.get("Authorization")?.replace(/^Bearer /, "") ?? "");
    const stored = this.getMeta("cred_hash");
    if (!cred || !stored) return errorResponse("not_found", "Unknown store", 404);
    if (!safeEqual(await sha256Hex(cred.secret), stored)) return errorResponse("unauthorized", "Invalid credential", 401);
    if (this.getMeta("blocked") === "1") return errorResponse("store_blocked", "This store is blocked", 403);

    // One accepted connect per throttle window per store.
    const now = Date.now();
    const throttle = intVar(this.env.CONNECT_THROTTLE_MS, 5000);
    const last = Number(this.getMeta("last_connect_ms") ?? "0");
    if (now - last < throttle) {
      const wait = Math.max(1, Math.ceil((throttle - (now - last)) / 1000));
      return errorResponse("rate_limited", "Reconnecting too fast", 429, {}, { "Retry-After": String(wait) });
    }
    this.setMeta("last_connect_ms", String(now));

    const proto = Number(new URL(request.url).searchParams.get("proto"));
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    // A newer connection replaces the older one.
    for (const old of this.ctx.getWebSockets()) this.drop(old, CloseCode.Replaced, "replaced");

    this.ctx.acceptWebSocket(server);
    const state: SocketState = { proto, connected_at: now, hello: false, dead: false };
    server.serializeAttachment(state);
    return new Response(null, { status: 101, webSocket: client });
  }

  // ---- hibernation handlers ----

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") return void ws.close(1003, "text only");
    if (message.length > MAX_FRAME_BYTES || (message.length > MAX_FRAME_BYTES / 4 && new TextEncoder().encode(message).byteLength > MAX_FRAME_BYTES)) {
      return void ws.close(1009, "frame too large");
    }
    if (message === PING_TEXT) return; // normally answered by the runtime already

    const frame = parseFrame(message);
    if (!frame) return void ws.close(1008, "bad frame");
    if (frame.kind === "reply") return this.onReply(ws, frame.reply);

    const req = frame.req;
    const state = ws.deserializeAttachment() as SocketState | null;
    if (!state || state.dead) return;
    if (req.type === "hello") {
      const reply = await this.onHello(ws, state, req);
      if (reply) ws.send(JSON.stringify(reply));
      return;
    }
    if (!state.hello) return void ws.send(JSON.stringify(fail(req.id, "not_ready", "Send hello first", 400)));
    ws.send(JSON.stringify(fail(req.id, "unknown_type", `Unknown type: ${req.type.slice(0, 40)}`, 400)));
  }

  override async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    this.failPendingFor(ws);
    try {
      // Echo a valid close code. 1005/1006 and out-of-range values cannot be sent.
      ws.close(code >= 1000 && code <= 4999 && code !== 1005 && code !== 1006 ? code : 1000);
    } catch {
      // already closed
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    this.failPendingFor(ws);
  }

  // ---- internals ----

  /** Returns the reply to send, or null when the socket was already answered and closed. */
  private async onHello(ws: WebSocket, state: SocketState, req: WireRequest): Promise<Reply | null> {
    const p = req.payload as Record<string, unknown> | null;
    const proto = p?.proto;
    if (typeof proto !== "number" || !Number.isInteger(proto)) return fail(req.id, "bad_request", "Invalid proto", 400);
    const minProto = intVar(this.env.MIN_POS_PROTO, 1);
    if (proto < minProto) {
      // Tell the POS why, then close. The POS must stop reconnecting for an hour.
      ws.send(
        JSON.stringify({
          v: 1,
          type: "reply",
          re: req.id,
          ok: false,
          error: { code: "pos_update_required", message: "Please update FloCafe", status: 426, min_version: this.env.MIN_POS_VERSION },
        }),
      );
      this.drop(ws, CloseCode.UpdateRequired, "update required");
      return null;
    }
    const profile = cleanProfile(p?.profile);
    const appVersion = typeof p?.app_version === "string" ? p.app_version.slice(0, 32) : "";
    if (!profile) return fail(req.id, "bad_request", "Invalid profile", 400);

    ws.serializeAttachment({ ...state, proto, hello: true } satisfies SocketState);

    // Write only on change, to keep row writes low.
    const json = JSON.stringify(profile);
    const prev = this.ctx.storage.sql.exec<{ json: string }>("SELECT json FROM profile WHERE id = 1").toArray()[0];
    if (prev?.json !== json) {
      this.ctx.storage.sql.exec(
        "INSERT INTO profile (id, json, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json, updated_at = excluded.updated_at",
        json,
        Date.now(),
      );
    }
    if (this.getMeta("app_version") !== appVersion) this.setMeta("app_version", appVersion);
    if (this.getMeta("proto") !== String(proto)) this.setMeta("proto", String(proto));

    // One D1 write per connect. A failure here must not break the connection.
    const storeId = this.getMeta("store_id");
    if (storeId) {
      try {
        await this.env.DB.prepare("UPDATE stores SET last_connect_at = ?1, app_version = ?2 WHERE store_id = ?3")
          .bind(Date.now(), appVersion, storeId)
          .run();
      } catch {
        // directory is best effort
      }
    }
    const reply: HelloReply = { server_time: Date.now(), min_proto: minProto };
    return ok(req.id, reply);
  }

  private onReply(ws: WebSocket, reply: Reply): void {
    const entry = this.pending.get(reply.re);
    if (!entry || entry.ws !== ws) return; // late or foreign reply
    this.settle(reply.re, reply.ok ? { ok: true, payload: reply.payload } : { ok: false, error: reply.error });
  }

  private settle(id: string, result: RequestResult): void {
    const entry = this.pending.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.pending.delete(id);
    entry.resolve(result);
  }

  private failPendingFor(ws: WebSocket): void {
    for (const [id, entry] of this.pending) {
      if (entry.ws === ws) {
        this.settle(id, { ok: false, error: { code: "store_offline", message: "Store is offline", status: 503 } });
      }
    }
  }

  /** Marks a socket dead (so it stops counting as online at once) and closes it. */
  private drop(ws: WebSocket, code: number, reason: string): void {
    try {
      const state = ws.deserializeAttachment() as SocketState | null;
      if (state) ws.serializeAttachment({ ...state, dead: true } satisfies SocketState);
      ws.close(code, reason);
    } catch {
      // already closed
    }
    this.failPendingFor(ws);
  }

  private liveSocket(): WebSocket | null {
    const now = Date.now();
    const window = intVar(this.env.OFFLINE_AFTER_MS, 75_000);
    for (const ws of this.ctx.getWebSockets()) {
      const state = ws.deserializeAttachment() as SocketState | null;
      if (!state?.hello || state.dead) continue;
      const pong = this.ctx.getWebSocketAutoResponseTimestamp(ws)?.getTime() ?? 0;
      if (now - Math.max(pong, state.connected_at) <= window) return ws;
    }
    return null;
  }
}

function str(v: unknown, max = 100): string | null {
  return typeof v === "string" && v.length <= max ? v : null;
}

function cleanProfile(v: unknown): StoreProfile | null {
  if (typeof v !== "object" || v === null) return null;
  const p = v as Record<string, unknown>;
  const out: StoreProfile = {
    name: str(p.name, 120) ?? "",
    currency: str(p.currency, 8) ?? "",
    symbol: str(p.symbol, 8) ?? "",
    locale: str(p.locale, 35) ?? "",
    timezone: str(p.timezone, 64) ?? "",
    business_day_start: str(p.business_day_start, 8) ?? "",
  };
  return out;
}
