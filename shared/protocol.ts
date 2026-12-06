// FloConnect wire protocol. Dependency-free on purpose: copy this single file
// into the POS and the phone app. See docs/design.md section 3.

/** Current protocol version. Raise only for changes old peers cannot ignore. */
export const PROTO = 1;

/** Largest accepted WebSocket frame, in bytes. */
export const MAX_FRAME_BYTES = 1024 * 1024;

/** Text message the POS sends every 30 s. The server answers it itself. */
export const PING_TEXT = "ping";
export const PONG_TEXT = "pong";
export const PING_INTERVAL_MS = 30_000;

/** The POS counts as offline when its last auto-response is older than this. */
export const OFFLINE_AFTER_MS = 75_000;

/** WebSocket close codes (application range 4000-4999). */
export const CloseCode = {
  /** A newer connection for the same store replaced this one. */
  Replaced: 4000,
  /** Operator blocked the store. Do not reconnect. */
  Blocked: 4403,
  /** The POS did not answer a request in time; the server dropped the socket. */
  PosTimeout: 4408,
  /** Protocol too old. Stop reconnecting for at least 1 hour and ask the owner to update. */
  UpdateRequired: 4426,
  /** The POS sent too many requests on this socket. Reconnects are refused (429) for a while. */
  TooManyRequests: 4429,
} as const;

/** Reconnect guidance for clients, in milliseconds. */
export const RECONNECT = {
  minMs: 2_000,
  maxMs: 120_000,
  /** After 4426 or 4403. */
  stopMs: 60 * 60 * 1000,
} as const;

export type ErrorCode =
  | "bad_request"
  | "payload_too_large"
  | "unauthorized"
  | "device_revoked"
  | "not_found"
  | "store_blocked"
  | "pos_update_required"
  | "app_update_required"
  | "rate_limited"
  | "enrol_capped"
  | "store_offline"
  | "pos_timeout"
  | "busy"
  | "bad_reply"
  | "reply_too_large"
  | "pair_unavailable"
  | "pair_rejected"
  | "pair_timeout"
  | "pair_expired"
  | "device_limit"
  | "unknown_type"
  | "not_ready"
  | "internal";

export interface ErrorBody {
  code: ErrorCode;
  message: string;
  status?: number;
  min_version?: string;
  /** `pair_timeout` on `finish`: true when the attempt is over and polling again is pointless. */
  final?: boolean;
}

/** Limits shared by the server and the clients (docs/design.md sections 5, 7). */
export const LIMITS = {
  maxDevices: 10,
  maxAttemptsPerCode: 3,
  maxClaimsPerHour: 10,
  pairTtlMs: 5 * 60 * 1000,
  attemptDeadlineMs: 120_000,
  finishPollMs: 25_000,
  reportsPerDevicePerMin: 30,
  reportsPerStorePerMin: 120,
  maxInFlight: 4,
  maxBodyBytes: 4096,
  posReplyTimeoutMs: 15_000,
  /** Per POS socket: requests and unsolicited/unmatched replies (matched replies do not count) per minute, and the `pair.open` bucket (burst, then one per refill). */
  posRequestsPerMin: 60,
  pairOpenBurst: 3,
  pairOpenRefillMs: 10_000,
  /** After close 4429 the store's reconnects are refused this long. */
  posBanMs: 60_000,
  /** The POS's own pairing limits (protocol.md 5.2). A malicious relay ignores the server's, so the POS enforces these. */
  posClaimsPerDay: 20,
} as const;

const DEVICE_TOKEN_RE = /^flo_dv_([0-9a-f]{24})_([0-9a-f]{16})_([A-Za-z0-9_-]{43})$/;

/** Splits `flo_dv_<store_id>_<device_id>_<secret>`; returns null when the shape is wrong. */
export function parseDeviceToken(value: string): { storeId: string; deviceId: string; secret: string } | null {
  const m = DEVICE_TOKEN_RE.exec(value);
  return m ? { storeId: m[1]!, deviceId: m[2]!, secret: m[3]! } : null;
}

/** An HTTP answer produced inside the Durable Object. The Worker turns it into a Response. */
export interface ApiResult {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

/** The store as the phone sees it (summary and pairing answers). */
export interface StoreInfo {
  id: string;
  name: string;
  currency: string;
  currency_symbol: string;
  locale: string;
  timezone: string;
  business_day_start: string;
}

export interface DeviceInfo {
  device_id: string;
  name: string;
  platform: string;
  key_id: string;
  created_at: number;
  last_used_day: string | null;
}

export interface PairOpenPayload {
  revoke_all?: boolean;
  wrapped_key: string;
  key_id: string;
}

export interface PairOpenReply {
  code: string;
  /** `flo://pair?s=..&p=..&h=..`. The POS appends `&k=<P>`. */
  qr: string;
  expires_at: number;
}

export interface PairingBundle {
  device_token: string;
  store: StoreInfo & { paired_at: string };
  generation: number;
  key_id: string;
  wrapped_key: string;
}

/** Encrypted report reply carried in `report.get`'s reply and in the HTTP body. */
export interface EncReport {
  enc: 1;
  kid: string;
  n: string;
  ct: string;
}

/** `{ v:1, id, type, payload }` request, in either direction. */
export interface Request<T = unknown> {
  v: 1;
  id: string;
  type: string;
  payload: T;
}

/** `{ v:1, type:"reply", re, ok, payload | error }`. */
export type Reply<T = unknown> =
  | { v: 1; type: "reply"; re: string; ok: true; payload: T }
  | { v: 1; type: "reply"; re: string; ok: false; error: ErrorBody };

export interface StoreProfile {
  name: string;
  currency: string;
  symbol: string;
  locale: string;
  timezone: string;
  business_day_start: string;
}

export interface HelloPayload {
  proto: number;
  app: string;
  app_version: string;
  report_contract: number[];
  profile: StoreProfile;
}

export interface HelloReply {
  server_time: number;
  min_proto: number;
  /** Active paired devices, so a reconnecting POS can reconcile missed `device.event` frames. */
  devices?: DeviceInfo[];
}

export interface EnrollRequest {
  proto: number;
  product: string;
  app_version: string;
  name: string;
}

export interface EnrollReply {
  store_id: string;
  credential: string;
}

export const STORE_ID_RE = /^[0-9a-f]{24}$/;
const CREDENTIAL_RE = /^flo_cn_([0-9a-f]{24})_([A-Za-z0-9_-]{43})$/;

/** Splits `flo_cn_<store_id>_<secret>`; returns null when the shape is wrong. */
export function parseCredential(value: string): { storeId: string; secret: string } | null {
  const m = CREDENTIAL_RE.exec(value);
  return m ? { storeId: m[1]!, secret: m[2]! } : null;
}

export function ok<T>(re: string, payload: T): Reply<T> {
  return { v: 1, type: "reply", re, ok: true, payload };
}

export function fail(re: string, code: ErrorCode, message: string, status = 400): Reply<never> {
  return { v: 1, type: "reply", re, ok: false, error: { code, message, status } };
}

export type Frame = { kind: "request"; req: Request } | { kind: "reply"; reply: Reply };

/** Parses a text frame into a request or reply envelope, or null if malformed. */
export function parseFrame(text: string): Frame | null {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof data !== "object" || data === null) return null;
  const r = data as Record<string, unknown>;
  if (r.v !== 1) return null;
  if (r.type === "reply") {
    if (typeof r.re !== "string" || typeof r.ok !== "boolean") return null;
    // A failed reply always carries an error object; a POS that sends none gets `bad_reply`.
    if (!r.ok && (typeof r.error !== "object" || r.error === null || Array.isArray(r.error))) {
      r.error = { code: "bad_reply", message: "The POS reported an error", status: 502 };
    }
    return { kind: "reply", reply: r as unknown as Reply };
  }
  if (typeof r.id !== "string" || r.id.length === 0 || r.id.length > 64) return null;
  if (typeof r.type !== "string") return null;
  return { kind: "request", req: { v: 1, id: r.id, type: r.type, payload: r.payload } };
}
