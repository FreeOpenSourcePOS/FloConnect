import { DurableObject } from "cloudflare:workers";
import {
  CloseCode,
  LIMITS,
  MAX_FRAME_BYTES,
  PING_TEXT,
  PONG_TEXT,
  fail,
  ok,
  parseCredential,
  parseDeviceToken,
  parseFrame,
  type ApiResult,
  type DeviceInfo,
  type EncReport,
  type ErrorBody,
  type ErrorCode,
  type HelloReply,
  type PairOpenReply,
  type PairingBundle,
  type Reply,
  type Request as WireRequest,
  type StoreInfo,
  type StoreProfile,
} from "../shared/protocol.ts";
import { CODE_ALPHABET, isB64uLen, isPubkeyB64u } from "../shared/transcript.ts";
import { randomBase64Url, randomHex, safeEqual, sha256Hex } from "./crypto.ts";
import { intVar, PRODUCT_NAMES, type Env } from "./env.ts";
import { apiError, errorResponse } from "./http.ts";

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

// `type` (not `interface`) so these satisfy the SQL row constraint.
type DeviceRow = {
  device_id: string;
  token_hash: string;
  name: string;
  platform: string;
  app_version: string;
  key_id: string;
  created_at: number;
  last_used_day: string | null;
  revoked_at: number | null;
};

type PairingRow = {
  code_hash: string;
  qr_secret_hash: string;
  qr_wrapped_key: string;
  key_id: string;
  attempts: number;
  expires_at: number;
};

/** claimed -> revealing -> revealed -> approved | rejected. Anything else deletes the row. */
type AttemptRow = {
  attempt_id: string;
  secret_hash: string;
  device_id: string;
  device_name: string;
  platform: string;
  app_version: string;
  commit_hex: string;
  state: string;
  deadline: number;
  wrapped_key: string | null;
  key_id: string | null;
};

const ACTIVE_STATES = ["claimed", "revealing", "revealed"];
const REVOKED_KEEP_MS = 30 * 24 * 3600 * 1000;
const RESERVED_RELAY_ERRORS = new Set([
  "unauthorized",
  "device_revoked",
  "store_blocked",
  "app_update_required",
  "pos_update_required",
]);

const unavailable = () => apiError("pair_unavailable", "This code is not valid. Ask for a new one.", 404);
const offline = () => apiError("store_offline", "Store is offline", 503);

/** The 8-character Crockford code: 40 random bits, 5 per character. */
function randomCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(5));
  let acc = 0;
  let bits = 0;
  let out = "";
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += CODE_ALPHABET[(acc >> (bits - 5)) & 31];
      bits -= 5;
      acc &= (1 << bits) - 1;
    }
  }
  return out;
}

/**
 * One Durable Object per store. It holds the POS socket with the hibernation
 * API, so it accrues no duration while idle. No alarms and no background timers:
 * the only timers are request-scoped (the POS reply timeout and the `finish` long poll).
 */
export class StoreRoom extends DurableObject<Env> {
  private pending = new Map<string, Pending>();
  private waiters = new Map<string, Set<() => void>>();
  private deviceHits = new Map<string, { start: number; n: number }>();
  private storeHits = { start: 0, n: 0 };
  private pairOpenSeq = 0;
  private deadSockets = new WeakSet<WebSocket>();
  /** Per-socket request budget, in memory only (no storage writes on the hot path). Resets if the object is evicted. */
  private sockHits = new WeakMap<WebSocket, { start: number; n: number; tokens: number; refillAt: number }>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      const sql = ctx.storage.sql;
      sql.exec("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)");
      sql.exec("CREATE TABLE IF NOT EXISTS profile (id INTEGER PRIMARY KEY CHECK(id = 1), json TEXT, updated_at INTEGER)");
      sql.exec(
        "CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, name TEXT, platform TEXT, app_version TEXT, key_id TEXT, created_at INTEGER, last_used_day TEXT, revoked_at INTEGER)",
      );
      sql.exec(
        "CREATE TABLE IF NOT EXISTS pairing (id INTEGER PRIMARY KEY CHECK(id = 1), code_hash TEXT, qr_secret_hash TEXT, qr_wrapped_key TEXT, key_id TEXT, attempts INTEGER, expires_at INTEGER)",
      );
      sql.exec(
        "CREATE TABLE IF NOT EXISTS attempt (id INTEGER PRIMARY KEY CHECK(id = 1), attempt_id TEXT, secret_hash TEXT, device_id TEXT, device_name TEXT, platform TEXT, app_version TEXT, commit_hex TEXT, state TEXT, deadline INTEGER, wrapped_key TEXT, key_id TEXT)",
      );
      sql.exec("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT, device_id TEXT)");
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

  private get storeId(): string {
    return this.getMeta("store_id") ?? "";
  }

  private audit(kind: string, deviceId: string | null): void {
    const sql = this.ctx.storage.sql;
    sql.exec("INSERT INTO audit (ts, kind, device_id) VALUES (?, ?, ?)", Date.now(), kind, deviceId);
    sql.exec("DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - 100");
  }

  private getSession(): PairingRow | null {
    return this.ctx.storage.sql.exec<PairingRow>("SELECT * FROM pairing WHERE id = 1").toArray()[0] ?? null;
  }

  private getAttempt(): AttemptRow | null {
    return this.ctx.storage.sql.exec<AttemptRow>("SELECT * FROM attempt WHERE id = 1").toArray()[0] ?? null;
  }

  private getDevice(deviceId: string): DeviceRow | null {
    return this.ctx.storage.sql.exec<DeviceRow>("SELECT * FROM devices WHERE device_id = ?", deviceId).toArray()[0] ?? null;
  }

  private activeDeviceCount(): number {
    return this.ctx.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM devices WHERE revoked_at IS NULL").one().n;
  }

  private storeInfo(): StoreInfo {
    const row = this.ctx.storage.sql.exec<{ json: string }>("SELECT json FROM profile WHERE id = 1").toArray()[0];
    const p: Partial<StoreProfile> = row ? JSON.parse(row.json) : {};
    return {
      id: this.storeId,
      name: p.name || this.getMeta("name") || "",
      currency: p.currency ?? "",
      currency_symbol: p.symbol ?? "",
      locale: p.locale ?? "",
      timezone: p.timezone ?? "",
      business_day_start: p.business_day_start ?? "",
    };
  }

  private generation(): number {
    return Number(this.getMeta("generation") ?? "1");
  }

  private isBlocked(): boolean {
    return this.getMeta("blocked") === "1";
  }

  // ---- RPC (called by the Worker, never by clients) ----

  /** Stores the credential hash. Called once by enrolment. */
  async init(storeId: string, credHash: string, product: string, now: number, name = ""): Promise<void> {
    if (this.getMeta("cred_hash")) throw new Error("already initialised");
    this.setMeta("store_id", storeId);
    this.setMeta("cred_hash", credHash);
    this.setMeta("product", product);
    this.setMeta("created_at", String(now));
    this.setMeta("generation", "1");
    if (name) this.setMeta("name", name.slice(0, 80));
  }

  /** Blocks or unblocks the store. Returns false if the store was never enrolled. */
  async setBlocked(blocked: boolean): Promise<boolean> {
    if (!this.getMeta("cred_hash")) return false;
    this.setMeta("blocked", blocked ? "1" : "0");
    if (blocked) {
      for (const ws of this.ctx.getWebSockets()) this.drop(ws, CloseCode.Blocked, "blocked");
      this.burnSession();
      this.endActiveAttempt();
      const a = this.getAttempt();
      if (a && a.state === "approved") {
        this.ctx.storage.sql.exec("DELETE FROM devices WHERE device_id = ?", a.device_id);
        this.ctx.storage.sql.exec("DELETE FROM attempt WHERE id = 1");
        this.wake(a.attempt_id);
      }
    }
    return true;
  }

  /** `relay_connected` only if a helloed socket answered a ping within the offline window. */
  async connection(): Promise<"relay_connected" | "store_offline"> {
    return this.liveSocket() ? "relay_connected" : "store_offline";
  }

  /** Sends a request to the POS and waits for its reply (15 s). */
  async request(type: string, payload: unknown): Promise<RequestResult> {
    return this.sendRequest(type, payload);
  }

  // ---- phone API (RPC from the Worker) ----

  /** Phone: `GET /summary`. Answered from the profile and the socket state alone; never wakes the POS. */
  async summary(token: string): Promise<ApiResult> {
    const auth = await this.authDevice(token);
    if ("status" in auth) return auth;
    this.sweep();
    return { status: 200, body: { store: this.storeInfo(), connection: this.liveSocket() ? "relay_connected" : "store_offline", generation: this.generation() } };
  }

  /** Phone: `DELETE /device`. The phone unpairs itself. */
  async unpair(token: string): Promise<ApiResult> {
    const auth = await this.authDevice(token);
    if ("status" in auth) return auth;
    this.sweep();
    this.revokeDevice(auth.device.device_id, "device_unpaired");
    return { status: 200, body: { revoked: 1 } };
  }

  /** Phone: `GET /live/report`. Relays one `report.get` and returns the POS's ciphertext untouched. */
  async report(token: string, rid: string, query: Record<string, unknown>): Promise<ApiResult> {
    const auth = await this.authDevice(token);
    if ("status" in auth) return auth;
    const dev = auth.device;

    const limited = this.reportRateLimit(dev.device_id);
    if (limited) return apiError("rate_limited", "Too many report requests", 429, {}, { "Retry-After": String(limited) });
    if (!this.liveSocket()) return offline();

    const r = await this.sendRequest("report.get", { rid, device_id: dev.device_id, kid: dev.key_id, query });

    // A block or revoke that arrived while the POS was working must not yield new ciphertext.
    if (this.isBlocked()) return apiError("store_blocked", "This store is blocked", 403);
    const now = this.getDevice(dev.device_id);
    if (!now || now.revoked_at) return apiError("device_revoked", "This device was removed", 401);

    if (!r.ok) {
      const e = r.error;
      let status = Number.isInteger(e.status) && (e.status as number) >= 400 && (e.status as number) < 600 ? (e.status as number) : 502;
      // A POS must not be able to make the phone purge its credential, spoof a block, or force an app update.
      if (status === 401 || status === 403 || status === 426) status = 502;
      const rawCode = typeof e.code === "string" && /^[a-z_]{1,40}$/.test(e.code) ? e.code : "bad_reply";
      const code = (RESERVED_RELAY_ERRORS.has(rawCode) ? "bad_reply" : rawCode) as ErrorCode;
      const msg = typeof e.message === "string" ? e.message.slice(0, 200) : "";
      return apiError(code, msg || "The POS reported an error", status);
    }
    const p = r.payload as Partial<EncReport> | null;
    if (
      !p ||
      p.enc !== 1 ||
      p.kid !== dev.key_id ||
      !isB64uLen(p.n, 12) ||
      typeof p.ct !== "string" ||
      p.ct.length < 22 ||
      !/^[A-Za-z0-9_-]+$/.test(p.ct)
    ) {
      return apiError("bad_reply", "The POS answer was not an encrypted report", 502);
    }
    const body: EncReport = { enc: 1, kid: p.kid, n: p.n, ct: p.ct };
    return { status: 200, body };
  }

  /** Phone: `POST /pairing/redeem` (QR route). */
  async redeem(a: { p: string; deviceName: string; platform: string; appVersion: string }): Promise<ApiResult> {
    if (this.isBlocked()) return unavailable();
    // All awaits first: everything below the hashes is synchronous, so two redeems cannot both win.
    const pHash = await sha256Hex(a.p);
    const deviceId = randomHex(8);
    const secret = randomBase64Url(32);
    const tokenHash = await sha256Hex(secret);
    if (this.isBlocked()) return unavailable();
    this.sweep();
    const s = this.getSession();
    const now = Date.now();
    if (!s || s.expires_at <= now) return unavailable();
    if (!safeEqual(pHash, s.qr_secret_hash)) return unavailable();
    if (this.activeDeviceCount() >= LIMITS.maxDevices) return apiError("device_limit", "This store already has 10 phones", 409);

    this.insertDevice(deviceId, tokenHash, a.deviceName, a.platform, a.appVersion, s.key_id, now);
    this.burnSession();
    this.endActiveAttempt();
    this.audit("paired_qr", deviceId);
    this.pushEvent("paired", deviceId);
    const bundle: PairingBundle = {
      device_token: `flo_dv_${this.storeId}_${deviceId}_${secret}`,
      store: { ...this.storeInfo(), paired_at: new Date(now).toISOString() },
      generation: this.generation(),
      key_id: s.key_id,
      wrapped_key: s.qr_wrapped_key,
    };
    return { status: 200, body: bundle };
  }

  /** Phone: `POST /pairing/claim` (manual route). The Worker already matched the code in D1. */
  async claim(a: { codeHash: string; deviceName: string; platform: string; appVersion: string }): Promise<ApiResult> {
    if (this.isBlocked()) return unavailable();
    // All awaits first: the check-and-insert below is synchronous, so only one claim can win.
    const attemptSecret = randomBase64Url(32);
    const secretHash = await sha256Hex(attemptSecret);
    if (this.isBlocked()) return unavailable();
    this.sweep();
    const now = Date.now();
    const s = this.getSession();
    if (!s || s.expires_at <= now || !safeEqual(a.codeHash, s.code_hash) || s.attempts >= LIMITS.maxAttemptsPerCode) return unavailable();
    const cur = this.getAttempt();
    // One active attempt per session. An approved attempt also blocks until its phone collected the
    // bundle or the deadline passed (sweep then deletes its device row): replacing it would leave a
    // live token that nobody was ever given.
    if (cur && (ACTIVE_STATES.includes(cur.state) || cur.state === "approved")) return unavailable();

    if (this.activeDeviceCount() >= LIMITS.maxDevices) return apiError("device_limit", "This store already has 10 phones", 409);
    if (!this.liveSocket()) return offline();

    // 10 claims per hour per store (counted only for claims that can actually proceed to the POS).
    let winStart = Number(this.getMeta("claim_win") ?? "0");
    let n = Number(this.getMeta("claim_n") ?? "0");
    if (now - winStart >= 3_600_000) {
      winStart = now;
      this.setMeta("claim_win", String(winStart));
      n = 0;
    }
    if (n >= LIMITS.maxClaimsPerHour) {
      const retryAfter = Math.max(1, Math.ceil((winStart + 3_600_000 - now) / 1000));
      return apiError("rate_limited", "Too many pairing requests for this store", 429, {}, { "Retry-After": String(retryAfter) });
    }
    this.setMeta("claim_n", String(n + 1));

    const attemptId = this.storeId + randomHex(8);
    const deviceId = randomHex(8);
    const deadline = now + intVar(this.env.ATTEMPT_DEADLINE_MS, LIMITS.attemptDeadlineMs);
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM attempt WHERE id = 1");
    sql.exec(
      "INSERT INTO attempt (id, attempt_id, secret_hash, device_id, device_name, platform, app_version, commit_hex, state, deadline) VALUES (1, ?, ?, ?, ?, ?, ?, '', 'claimed', ?)",
      attemptId,
      secretHash,
      deviceId,
      a.deviceName,
      a.platform,
      a.appVersion,
      deadline,
    );
    sql.exec("UPDATE pairing SET attempts = attempts + 1 WHERE id = 1");

    const r = await this.sendRequest("pair.claim", { attempt_id: attemptId, device_id: deviceId, device_name: a.deviceName, platform: a.platform });
    const checked = this.checkPairingReply(attemptId, "claimed", r);
    if (!checked.ok) return checked.res;
    const commit = (checked.payload as { commit?: unknown } | null)?.commit;
    if (typeof commit !== "string" || !/^[0-9a-f]{64}$/.test(commit)) {
      this.endActiveAttempt();
      return apiError("bad_reply", "The POS answer was not valid", 502);
    }
    sql.exec("UPDATE attempt SET commit_hex = ? WHERE id = 1", commit);
    return {
      status: 200,
      body: { attempt_id: attemptId, attempt_secret: attemptSecret, device_id: deviceId, store: { id: this.storeId, name: this.storeInfo().name }, commit, deadline },
    };
  }

  /** Phone: `POST /pairing/reveal`. Forwards (pka, Na) to the POS once and returns (pkb, Nb). */
  async reveal(a: { attemptId: string; attemptSecret: string; pka: string; na: string }): Promise<ApiResult> {
    if (this.isBlocked()) return unavailable();
    this.sweep();
    const row = await this.matchAttempt(a.attemptId, a.attemptSecret);
    // The state is checked again after the await and changed with no await in between:
    // a second reveal now finds it changed.
    if (this.isBlocked() || !row || !this.attemptIs(a.attemptId, ["claimed"])) return unavailable();
    this.ctx.storage.sql.exec("UPDATE attempt SET state = 'revealing' WHERE id = 1");

    const r = await this.sendRequest("pair.reveal", { attempt_id: a.attemptId, pka: a.pka, na: a.na });
    const checked = this.checkPairingReply(a.attemptId, "revealing", r);
    if (!checked.ok) return checked.res;
    const p = checked.payload as { pkb?: unknown; nb?: unknown } | null;
    if (!p || !isPubkeyB64u(p.pkb) || !isB64uLen(p.nb, 16)) {
      this.endActiveAttempt();
      return apiError("bad_reply", "The POS answer was not valid", 502);
    }
    this.ctx.storage.sql.exec("UPDATE attempt SET state = 'revealed' WHERE id = 1");
    return { status: 200, body: { pkb: p.pkb, nb: p.nb } };
  }

  /** Phone: `POST /pairing/finish`. Long poll until the owner decides. */
  async finish(a: { attemptId: string; attemptSecret: string }): Promise<ApiResult> {
    if (this.isBlocked()) return unavailable();
    this.sweep();
    const first = await this.matchAttempt(a.attemptId, a.attemptSecret);
    if (this.isBlocked() || !first) return unavailable();
    const pollMs = intVar(this.env.FINISH_POLL_MS, LIMITS.finishPollMs);
    const until = Date.now() + pollMs;
    for (;;) {
      if (this.isBlocked()) return unavailable();
      const row = this.getAttempt();
      if (!row || row.attempt_id !== a.attemptId) {
        return apiError("pair_timeout", "Pairing did not finish", 408, { final: true });
      }
      if (row.state === "rejected") {
        this.ctx.storage.sql.exec("DELETE FROM attempt WHERE id = 1");
        return apiError("pair_rejected", "The owner rejected this phone", 409);
      }
      const now = Date.now();
      if (row.deadline <= now) {
        this.sweep();
        return apiError("pair_timeout", "Pairing took too long", 408, { final: true });
      }
      if (row.state === "approved") return this.deliver(row);
      if (now >= until) return apiError("pair_timeout", "Still waiting for the owner", 408, { final: false });
      await this.waitForDecision(a.attemptId, Math.min(until, row.deadline) - now);
    }
  }

  // ---- pairing internals ----

  private attemptIs(attemptId: string, states: string[]): boolean {
    const a = this.getAttempt();
    return !!a && a.attempt_id === attemptId && states.includes(a.state);
  }

  private async matchAttempt(attemptId: string, secret: string): Promise<AttemptRow | null> {
    const secretHash = await sha256Hex(secret);
    const a = this.getAttempt();
    if (!a || a.attempt_id !== attemptId || (a.deadline <= Date.now() && ACTIVE_STATES.includes(a.state))) return null;
    return safeEqual(secretHash, a.secret_hash) ? a : null;
  }

  private checkPairingReply(
    attemptId: string,
    state: "claimed" | "revealing",
    r: RequestResult,
  ): { ok: true; payload: unknown } | { ok: false; res: ApiResult } {
    const cur = this.getAttempt();
    const same = cur !== null && cur.attempt_id === attemptId && cur.state === state;
    if (this.isBlocked()) {
      if (same) this.endActiveAttempt();
      return { ok: false, res: unavailable() };
    }
    if (!r.ok && (r.error.code === "pos_timeout" || r.error.code === "store_offline") && (!cur || same)) {
      if (same) this.endActiveAttempt();
      return { ok: false, res: this.transportError(r.error) };
    }
    if (!cur || !same) return { ok: false, res: unavailable() };
    if (cur.deadline <= Date.now()) {
      this.endActiveAttempt();
      return { ok: false, res: unavailable() };
    }
    if (!r.ok) {
      this.endActiveAttempt();
      return { ok: false, res: this.transportError(r.error) };
    }
    return { ok: true, payload: r.payload };
  }

  private transportError(e: ErrorBody): ApiResult {
    if (e.code === "pos_timeout") return apiError("pos_timeout", "The POS did not answer", 504);
    if (e.code === "store_offline") return offline();
    if (e.code === "busy") return apiError("busy", "Too many requests in flight", 429);
    // Any other POS-side refusal looks the same as an unusable code.
    return unavailable();
  }

  /**
   * Mints the device token secret here, at delivery: random, unrelated to `attempt_secret`, and sent
   * once. Until now the device row holds a placeholder hash that no secret can match.
   */
  private async deliver(row: AttemptRow): Promise<ApiResult> {
    // The only await comes first; everything below is synchronous, so exactly one finish wins.
    const secret = randomBase64Url(32);
    const tokenHash = await sha256Hex(secret);
    if (this.isBlocked()) return unavailable();
    const cur = this.getAttempt();
    if (!cur || cur.attempt_id !== row.attempt_id || cur.state !== "approved") return unavailable();
    if (cur.deadline <= Date.now()) {
      this.sweep();
      return apiError("pair_timeout", "Pairing took too long", 408, { final: true });
    }
    const dev = this.getDevice(cur.device_id);
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM attempt WHERE id = 1");
    if (!dev || dev.revoked_at || !cur.wrapped_key || !cur.key_id) return unavailable();
    sql.exec("UPDATE devices SET token_hash = ? WHERE device_id = ? AND revoked_at IS NULL", tokenHash, cur.device_id);
    this.pushEvent("paired", cur.device_id);
    const bundle: PairingBundle = {
      device_token: `flo_dv_${this.storeId}_${cur.device_id}_${secret}`,
      store: { ...this.storeInfo(), paired_at: new Date(dev.created_at).toISOString() },
      generation: this.generation(),
      key_id: cur.key_id,
      wrapped_key: cur.wrapped_key,
    };
    return { status: 200, body: bundle };
  }

  private waitForDecision(attemptId: string, ms: number): Promise<void> {
    return new Promise((resolve) => {
      let set = this.waiters.get(attemptId);
      if (!set) {
        set = new Set();
        this.waiters.set(attemptId, set);
      }
      const done = () => {
        clearTimeout(t);
        set.delete(done);
        if (set.size === 0) this.waiters.delete(attemptId);
        resolve();
      };
      const t = setTimeout(done, Math.max(1, ms));
      set.add(done);
    });
  }

  private wake(attemptId: string): void {
    const set = this.waiters.get(attemptId);
    if (!set) return;
    this.waiters.delete(attemptId);
    for (const f of [...set]) f();
  }

  /** Ends a not-yet-decided attempt (socket lost, session replaced, deadline). Decided ones are left to be delivered. */
  private endActiveAttempt(): void {
    const a = this.getAttempt();
    if (a && ACTIVE_STATES.includes(a.state)) {
      this.ctx.storage.sql.exec("DELETE FROM attempt WHERE id = 1");
      this.wake(a.attempt_id);
    }
  }

  /** Request-scoped housekeeping. No alarms: expired rows are removed when the next call arrives. */
  private sweep(): void {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    const a = this.getAttempt();
    if (a && a.deadline <= now) {
      // Never delivered: notify the POS to drop K_dev and forget the pending device row.
      if (a.state === "approved") {
        this.pushEvent("revoked", a.device_id);
        sql.exec("DELETE FROM devices WHERE device_id = ?", a.device_id);
      }
      sql.exec("DELETE FROM attempt WHERE id = 1");
      this.wake(a.attempt_id);
    }
    const s = this.getSession();
    if (s && s.expires_at <= now) sql.exec("DELETE FROM pairing WHERE id = 1");
    // Read first: a DELETE that removes nothing is still a write transaction on every call.
    const stale = sql.exec("SELECT 1 FROM devices WHERE revoked_at IS NOT NULL AND revoked_at < ? LIMIT 1", now - REVOKED_KEEP_MS).toArray();
    if (stale.length > 0) sql.exec("DELETE FROM devices WHERE revoked_at IS NOT NULL AND revoked_at < ?", now - REVOKED_KEEP_MS);
  }

  /** Burns the active pairing session (both the QR and the D1 code lookup) on completion, rejection, replacement, or store block. */
  private burnSession(): void {
    const s = this.getSession();
    if (!s) return;
    this.ctx.storage.sql.exec("DELETE FROM pairing WHERE id = 1");
    this.ctx.waitUntil(
      this.env.DB.prepare("DELETE FROM pairing_codes WHERE code_hash = ?1")
        .bind(s.code_hash)
        .run()
        .then(
          () => undefined,
          () => undefined,
        ),
    );
  }

  private insertDevice(deviceId: string, tokenHash: string, name: string, platform: string, appVersion: string, keyId: string, now: number): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO devices (device_id, token_hash, name, platform, app_version, key_id, created_at, last_used_day, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
      deviceId,
      tokenHash,
      name,
      platform,
      appVersion,
      keyId,
      now,
    );
  }

  private revokeDevice(deviceId: string, kind: string): boolean {
    const r = this.ctx.storage.sql.exec("UPDATE devices SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL", Date.now(), deviceId);
    if (r.rowsWritten === 0) return false;
    // If this device belonged to an undelivered approved attempt, clear the attempt so new claims are not blocked.
    const a = this.getAttempt();
    if (a && a.state === "approved" && a.device_id === deviceId) {
      this.ctx.storage.sql.exec("DELETE FROM attempt WHERE id = 1");
      this.wake(a.attempt_id);
    }
    this.audit(kind, deviceId);
    this.pushEvent("revoked", deviceId);
    return true;
  }

  private deviceInfo(d: DeviceRow): DeviceInfo {
    return { device_id: d.device_id, name: d.name, platform: d.platform, key_id: d.key_id, created_at: d.created_at, last_used_day: d.last_used_day };
  }

  /** Active, delivered paired devices (sweeps expired rows first and hides uncollected pending approvals). */
  private activeDevices(): DeviceInfo[] {
    this.sweep();
    const rows = this.ctx.storage.sql
      .exec<DeviceRow>("SELECT * FROM devices WHERE revoked_at IS NULL AND token_hash NOT LIKE 'pending:%' ORDER BY created_at")
      .toArray();
    return rows.map((d) => this.deviceInfo(d));
  }

  /** Tells the POS (no reply expected) so it can refresh its list and drop a revoked device's key. */
  private pushEvent(kind: "paired" | "revoked", deviceId: string): void {
    const dev = this.getDevice(deviceId);
    const ws = this.liveSocket();
    if (!ws || !dev) return;
    const frame: WireRequest = { v: 1, id: crypto.randomUUID(), type: "device.event", payload: { kind, device: this.deviceInfo(dev) } };
    this.safeSend(ws, JSON.stringify(frame));
  }

  // ---- phone auth and report limits ----

  /** Checks the token against the `devices` row (constant time). Never touches D1. */
  private async authDevice(token: string): Promise<{ device: DeviceRow } | ApiResult> {
    const t = parseDeviceToken(token);
    const deny = () => apiError("unauthorized", "Invalid token", 401);
    if (!t || t.storeId !== this.storeId) return deny();
    const secretHash = await sha256Hex(t.secret);
    const d = this.getDevice(t.deviceId);
    if (!d || !safeEqual(secretHash, d.token_hash)) return deny();
    if (this.isBlocked()) return apiError("store_blocked", "This store is blocked", 403);
    if (d.revoked_at) return apiError("device_revoked", "This device was removed", 401);
    const day = new Date().toISOString().slice(0, 10);
    if (d.last_used_day !== day) {
      this.ctx.storage.sql.exec("UPDATE devices SET last_used_day = ? WHERE device_id = ?", day, d.device_id); // at most once a day
      d.last_used_day = day;
    }
    return { device: d };
  }

  /** Fixed one-minute windows in memory: 30 per device and 120 per store. Returns Retry-After seconds, or 0. */
  private reportRateLimit(deviceId: string): number {
    const now = Date.now();
    const minute = 60_000;
    if (now - this.storeHits.start >= minute) this.storeHits = { start: now, n: 0 };
    if (this.deviceHits.size > LIMITS.maxDevices) {
      for (const [id, entry] of this.deviceHits) {
        if (now - entry.start >= minute) this.deviceHits.delete(id);
      }
    }
    let d = this.deviceHits.get(deviceId);
    if (!d || now - d.start >= minute) {
      d = { start: now, n: 0 };
      this.deviceHits.set(deviceId, d);
    }
    if (d.n >= LIMITS.reportsPerDevicePerMin) return Math.max(1, Math.ceil((d.start + minute - now) / 1000));
    if (this.storeHits.n >= LIMITS.reportsPerStorePerMin) return Math.max(1, Math.ceil((this.storeHits.start + minute - now) / 1000));
    d.n += 1;
    this.storeHits.n += 1;
    return 0;
  }

  // ---- POS requests ----

  private sendRequest(type: string, payload: unknown): Promise<RequestResult> {
    const ws = this.liveSocket();
    if (!ws) return Promise.resolve({ ok: false, error: { code: "store_offline", message: "Store is offline", status: 503 } });
    // Pairing steps are bounded to one active attempt per store and must not be starved by in-flight reports.
    if (type === "report.get" && this.pending.size >= LIMITS.maxInFlight) {
      return Promise.resolve({ ok: false, error: { code: "busy", message: "Too many requests in flight", status: 429 } });
    }
    const id = crypto.randomUUID();
    const timeoutMs = intVar(this.env.POS_REPLY_TIMEOUT_MS, LIMITS.posReplyTimeoutMs);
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
    if (!this.safeSend(ws, JSON.stringify(frame))) {
      this.settle(id, { ok: false, error: { code: "store_offline", message: "Store is offline", status: 503 } });
    }
    return result;
  }

  // ---- WebSocket upgrade ----

  override async fetch(request: Request): Promise<Response> {
    const cred = parseCredential(request.headers.get("Authorization")?.replace(/^Bearer /, "").trim() ?? "");
    const stored = this.getMeta("cred_hash");
    if (!cred || !stored) return errorResponse("not_found", "Unknown store", 404);
    if (!safeEqual(await sha256Hex(cred.secret), stored)) return errorResponse("unauthorized", "Invalid credential", 401);
    if (this.getMeta("blocked") === "1") return errorResponse("store_blocked", "This store is blocked", 403);

    // After close 4429 the store waits out a ban (one meta read here, one meta write only when it starts).
    const now = Date.now();
    const banUntil = Number(this.getMeta("ban_until") ?? "0");
    if (now < banUntil) {
      return errorResponse("rate_limited", "Too many requests on the last connection", 429, {}, { "Retry-After": String(Math.max(1, Math.ceil((banUntil - now) / 1000))) });
    }

    // One accepted connect per throttle window per store.
    const throttle = intVar(this.env.CONNECT_THROTTLE_MS, 5000);
    const last = Number(this.getMeta("last_connect_ms") ?? "0");
    if (now - last < throttle) {
      const wait = Math.max(1, Math.ceil((throttle - (now - last)) / 1000));
      return errorResponse("rate_limited", "Reconnecting too fast", 429, {}, { "Retry-After": String(wait) });
    }
    this.setMeta("last_connect_ms", String(now));

    const url = new URL(request.url);
    const host = url.host.toLowerCase();
    if (this.getMeta("host") !== host) this.setMeta("host", host);
    const proto = Number(url.searchParams.get("proto"));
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
    if (this.isSocketDead(ws)) return;
    if (typeof message !== "string") return this.drop(ws, 1003, "text only");
    if (message.length > MAX_FRAME_BYTES || (message.length > MAX_FRAME_BYTES / 4 && new TextEncoder().encode(message).byteLength > MAX_FRAME_BYTES)) {
      // The reply id cannot be read from an oversize frame, so fail whatever was waiting on this socket.
      this.failPendingFor(ws, { code: "reply_too_large", message: "The POS reply was too large", status: 502 });
      return this.drop(ws, 1009, "frame too large");
    }
    if (message === PING_TEXT) return; // normally answered by the runtime already

    const frame = parseFrame(message);
    if (!frame) return this.drop(ws, 1008, "bad frame");
    const state = ws.deserializeAttachment() as SocketState | null;
    if (!state || this.isSocketDead(ws)) return;
    if (frame.kind === "reply") {
      if (!state.hello) {
        if (this.overBudget(ws, "reply")) return this.banStore(ws);
        return;
      }
      return this.onReply(ws, frame.reply);
    }

    const req = frame.req;
    // `hello` is accepted once per socket (a reconnect is a new socket); the rest is a request budget.
    if ((req.type === "hello" && state.hello) || this.overBudget(ws, req.type)) return this.banStore(ws);
    if (req.type === "hello") {
      const reply = await this.onHello(ws, state, req);
      if (reply && !this.isSocketDead(ws)) this.safeSend(ws, JSON.stringify(reply));
      return;
    }
    if (!state.hello) return void this.safeSend(ws, JSON.stringify(fail(req.id, "not_ready", "Send hello first", 400)));
    let reply: Reply;
    try {
      reply = await this.onPosRequest(ws, req);
    } catch {
      reply = fail(req.id, "internal", "Internal error", 500);
    }
    if (!this.isSocketDead(ws)) this.safeSend(ws, JSON.stringify(reply));
  }

  /** Counts one POS request or unsolicited/unmatched reply. True when the socket is over its per-minute budget or its `pair.open` bucket is empty. */
  private overBudget(ws: WebSocket, type: string): boolean {
    const now = Date.now();
    const burst = intVar(this.env.PAIR_OPEN_BURST, LIMITS.pairOpenBurst);
    const refill = Math.max(1, intVar(this.env.PAIR_OPEN_REFILL_MS, LIMITS.pairOpenRefillMs));
    let h = this.sockHits.get(ws);
    if (!h) {
      h = { start: now, n: 0, tokens: burst, refillAt: now };
      this.sockHits.set(ws, h);
    }
    if (now - h.start >= 60_000) {
      h.start = now;
      h.n = 0;
    }
    h.n += 1;
    let over = h.n > intVar(this.env.POS_REQUESTS_PER_MIN, LIMITS.posRequestsPerMin);
    if (type === "pair.open") {
      const gained = Math.floor((now - h.refillAt) / refill);
      if (gained > 0) {
        h.tokens = Math.min(burst, h.tokens + gained);
        h.refillAt = h.tokens >= burst ? now : h.refillAt + gained * refill;
      } else if (h.tokens >= burst) {
        h.refillAt = now;
      }
      if (h.tokens <= 0) over = true;
      else h.tokens -= 1;
    }
    return over;
  }

  /** Closes the socket with 4429 and refuses this store's reconnects for a while. */
  private banStore(ws: WebSocket): void {
    this.setMeta("ban_until", String(Date.now() + intVar(this.env.POS_BAN_MS, LIMITS.posBanMs)));
    this.drop(ws, CloseCode.TooManyRequests, "too many requests");
  }

  override async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    const wasLive = this.markSocketDead(ws);
    this.failPendingFor(ws);
    if (wasLive) this.endActiveAttempt();
    try {
      // Echo a valid close code. 1005/1006 and out-of-range values cannot be sent.
      ws.close(code >= 1000 && code <= 4999 && code !== 1005 && code !== 1006 ? code : 1000);
    } catch {
      // already closed
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    const wasLive = this.markSocketDead(ws);
    this.failPendingFor(ws);
    if (wasLive) this.endActiveAttempt();
  }

  // ---- POS requests handled here ----

  private async onPosRequest(ws: WebSocket, req: WireRequest): Promise<Reply> {
    const p = (req.payload ?? {}) as Record<string, unknown>;
    switch (req.type) {
      case "pair.open":
        return this.onPairOpen(ws, req.id, p);
      case "pair.decision":
        return this.onPairDecision(req.id, p);
      case "devices.list":
        return ok(req.id, { devices: this.activeDevices() });
      case "device.revoke": {
        this.sweep();
        if (p.all === true) {
          const ids = this.ctx.storage.sql.exec<{ device_id: string }>("SELECT device_id FROM devices WHERE revoked_at IS NULL").toArray();
          let n = 0;
          for (const { device_id } of ids) if (this.revokeDevice(device_id, "revoked")) n++;
          return ok(req.id, { revoked: n });
        }
        if (typeof p.device_id !== "string" || !/^[0-9a-f]{16}$/.test(p.device_id)) return fail(req.id, "bad_request", "Invalid device_id", 400);
        return ok(req.id, { revoked: this.revokeDevice(p.device_id, "revoked") ? 1 : 0 });
      }
      default:
        return fail(req.id, "unknown_type", `Unknown type: ${req.type.slice(0, 40)}`, 400);
    }
  }

  private async onPairOpen(ws: WebSocket, id: string, p: Record<string, unknown>): Promise<Reply> {
    if (!isB64uLen(p.wrapped_key, 60) || !isB64uLen(p.key_id, 8)) return fail(id, "bad_request", "Invalid wrapped_key or key_id", 400);
    if (p.revoke_all !== undefined && typeof p.revoke_all !== "boolean") return fail(id, "bad_request", "Invalid revoke_all", 400);

    // Prepare all async work (hashes and D1 code reservation) before mutating DO SQLite,
    // so concurrent pair.open calls, D1 errors, or a dying socket cannot corrupt state.
    const seq = ++this.pairOpenSeq;
    const qrSecret = randomBase64Url(16);
    const qrSecretHash = await sha256Hex(qrSecret);
    const now = Date.now();
    const expiresAt = now + intVar(this.env.PAIR_TTL_MS, LIMITS.pairTtlMs);
    let code = "";
    let codeHash = "";
    await this.env.DB.prepare("DELETE FROM pairing_codes WHERE expires_at <= ?1").bind(now).run();
    for (let i = 0; ; i++) {
      code = randomCode();
      codeHash = await sha256Hex(code);
      try {
        await this.env.DB.prepare("INSERT INTO pairing_codes (code_hash, store_id, expires_at) VALUES (?1, ?2, ?3)").bind(codeHash, this.storeId, expiresAt).run();
        break;
      } catch (e) {
        if (i >= 4) throw e; // repeated collisions or D1 down
      }
    }

    if (seq !== this.pairOpenSeq || this.isSocketDead(ws) || this.isBlocked()) {
      this.ctx.waitUntil(
        this.env.DB.prepare("DELETE FROM pairing_codes WHERE code_hash = ?1")
          .bind(codeHash)
          .run()
          .then(
            () => undefined,
            () => undefined,
          ),
      );
      return fail(id, "pair_unavailable", "Pairing session superseded", 409);
    }

    // Everything below is synchronous: no await between revoke/burn and INSERT OR REPLACE.
    const sql = this.ctx.storage.sql;
    this.sweep();
    this.endActiveAttempt();
    this.burnSession();
    if (p.revoke_all) {
      const ids = sql.exec<{ device_id: string }>("SELECT device_id FROM devices WHERE revoked_at IS NULL").toArray();
      for (const { device_id } of ids) this.revokeDevice(device_id, "revoked");
      this.setMeta("generation", String(this.generation() + 1));
    }
    sql.exec(
      "INSERT OR REPLACE INTO pairing (id, code_hash, qr_secret_hash, qr_wrapped_key, key_id, attempts, expires_at) VALUES (1, ?, ?, ?, ?, 0, ?)",
      codeHash,
      qrSecretHash,
      p.wrapped_key,
      p.key_id,
      expiresAt,
    );
    this.audit(p.revoke_all ? "pair_open_revoke_all" : "pair_open", null);
    const host = this.getMeta("host") ?? "";
    const reply: PairOpenReply = { code, qr: `flo://pair?s=${this.storeId}&p=${qrSecret}&h=${host}`, expires_at: expiresAt };
    return ok(id, reply);
  }

  private async onPairDecision(id: string, p: Record<string, unknown>): Promise<Reply> {
    if (typeof p.attempt_id !== "string" || typeof p.approve !== "boolean") return fail(id, "bad_request", "Invalid decision", 400);
    const existing = this.getAttempt();
    if (existing && existing.attempt_id === p.attempt_id && existing.state === "revealed" && existing.deadline <= Date.now()) {
      this.sweep();
      return fail(id, "pair_expired", "The pairing attempt expired", 410);
    }
    this.sweep();
    const a = this.getAttempt();
    if (!a || a.attempt_id !== p.attempt_id) return fail(id, "pair_unavailable", "No such pairing attempt", 404);
    if (a.state !== "revealed") return fail(id, "bad_request", "Attempt is not ready for a decision", 409);
    const sql = this.ctx.storage.sql;
    if (!p.approve) {
      sql.exec("UPDATE attempt SET state = 'rejected' WHERE id = 1");
      this.burnSession();
      this.audit("pair_rejected", a.device_id);
      this.wake(a.attempt_id);
      return ok(id, { ok: true });
    }
    if (!isB64uLen(p.wrapped_key, 60) || !isB64uLen(p.key_id, 8)) return fail(id, "bad_request", "Invalid wrapped_key or key_id", 400);
    if (this.activeDeviceCount() >= LIMITS.maxDevices) return fail(id, "device_limit", "This store already has 10 phones", 409);
    // Only now does a device row exist, and it still has no usable token: `deliver` mints one.
    // The placeholder is not a hex digest, so no secret can ever match it.
    this.insertDevice(a.device_id, `pending:${a.attempt_id}`, a.device_name, a.platform, a.app_version, p.key_id, Date.now());
    sql.exec("UPDATE attempt SET state = 'approved', wrapped_key = ?, key_id = ? WHERE id = 1", p.wrapped_key, p.key_id);
    this.burnSession();
    this.audit("paired_manual", a.device_id);
    this.wake(a.attempt_id);
    return ok(id, { ok: true });
  }

  // ---- internals ----

  /** Returns the reply to send, or null when the socket was already answered and closed. */
  private async onHello(ws: WebSocket, state: SocketState, req: WireRequest): Promise<Reply | null> {
    const p = req.payload as Record<string, unknown> | null;
    const proto = p?.proto;
    if (typeof proto !== "number" || !Number.isInteger(proto)) return fail(req.id, "bad_request", "Invalid proto", 400);
    const minProto = intVar(this.env.MIN_POS_PROTO, 1);
    if (proto < minProto) {
      const product = this.getMeta("product") ?? "flocafe";
      const appName = PRODUCT_NAMES.get(product) ?? "FloCafe";
      // Tell the POS why, then close. The POS must stop reconnecting for an hour.
      this.safeSend(
        ws,
        JSON.stringify({
          v: 1,
          type: "reply",
          re: req.id,
          ok: false,
          error: { code: "pos_update_required", message: `Please update ${appName}`, status: 426, min_version: this.env.MIN_POS_VERSION },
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

    // One D1 write per connect (upserts if the initial enrolment directory insert failed). Best effort.
    const storeId = this.getMeta("store_id");
    if (storeId) {
      try {
        const now = Date.now();
        await this.env.DB.prepare(
          "INSERT INTO stores (store_id, product, created_at, last_connect_at, app_version, status) VALUES (?1, ?2, ?3, ?4, ?5, 'active') ON CONFLICT(store_id) DO UPDATE SET last_connect_at = excluded.last_connect_at, app_version = excluded.app_version",
        )
          .bind(storeId, this.getMeta("product") ?? "flocafe", Number(this.getMeta("created_at") ?? String(now)), now, appVersion)
          .run();
      } catch {
        // directory is best effort
      }
    }
    const reply: HelloReply = { server_time: Date.now(), min_proto: minProto, devices: this.activeDevices() };
    return ok(req.id, reply);
  }

  private safeSend(ws: WebSocket, text: string): boolean {
    try {
      ws.send(text);
      return true;
    } catch {
      return false;
    }
  }

  private markSocketDead(ws: WebSocket): boolean {
    const alreadyDead = this.deadSockets.has(ws);
    this.deadSockets.add(ws);
    let state: SocketState | null = null;
    try {
      state = ws.deserializeAttachment() as SocketState | null;
    } catch {
      return false;
    }
    const wasLive = !alreadyDead && !!state && !state.dead;
    if (state && !state.dead) {
      try {
        ws.serializeAttachment({ ...state, dead: true } satisfies SocketState);
      } catch {
        // closing socket may reject serializeAttachment
      }
    }
    return wasLive;
  }

  private isSocketDead(ws: WebSocket): boolean {
    if (this.deadSockets.has(ws)) return true;
    if (typeof ws.readyState === "number" && ws.readyState !== 1) return true;
    try {
      const state = ws.deserializeAttachment() as SocketState | null;
      return !state || state.dead;
    } catch {
      return true;
    }
  }

  private onReply(ws: WebSocket, reply: Reply): void {
    const entry = this.pending.get(reply.re);
    if (!entry || entry.ws !== ws) {
      // Unsolicited or unmatched replies count against the per-socket budget so a POS cannot flood the DO.
      if (this.overBudget(ws, "reply")) this.banStore(ws);
      return;
    }
    this.settle(reply.re, reply.ok ? { ok: true, payload: reply.payload } : { ok: false, error: reply.error });
  }

  private settle(id: string, result: RequestResult): void {
    const entry = this.pending.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.pending.delete(id);
    entry.resolve(result);
  }

  private failPendingFor(ws: WebSocket, error: ErrorBody = { code: "store_offline", message: "Store is offline", status: 503 }): void {
    for (const [id, entry] of this.pending) {
      if (entry.ws === ws) this.settle(id, { ok: false, error });
    }
  }

  /** Marks a socket dead (so it stops counting as online at once) and closes it. */
  private drop(ws: WebSocket, code: number, reason: string): void {
    const wasLive = this.markSocketDead(ws);
    try {
      ws.close(code, reason);
    } catch {
      // already closed
    }
    this.failPendingFor(ws);
    if (wasLive) this.endActiveAttempt();
  }

  private liveSocket(): WebSocket | null {
    const now = Date.now();
    const window = intVar(this.env.OFFLINE_AFTER_MS, 75_000);
    for (const ws of this.ctx.getWebSockets()) {
      if (this.isSocketDead(ws)) continue;
      const state = ws.deserializeAttachment() as SocketState | null;
      if (!state?.hello) continue;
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
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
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
