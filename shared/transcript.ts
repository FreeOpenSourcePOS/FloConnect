// FloConnect crypto transcript. Dependency-free on purpose: copy this single
// file (with shared/test-vectors.json) into FloCafe and RevFlo. It uses only
// `TextEncoder` and the global `crypto.subtle` (Node 20+, Workers, WebViews).
// It never touches keys: it builds the exact bytes that get hashed, wrapped or
// authenticated, so every implementation agrees. Spec: docs/protocol.md section 5.
//
// Conventions
//   * Strings are UTF-8. Numbers are written as ASCII decimal strings.
//   * lp(x) = 4-byte big-endian length || x.
//   * Binary on the wire is unpadded base64url (b64u). Digests that are sent
//     alone (the commitment) are lowercase hex.
//   * Public keys are uncompressed P-256 points: 65 bytes, 0x04 || X || Y.

const enc = new TextEncoder();

export type Bytes = Uint8Array;

/** Bytes of a string (UTF-8). */
export function utf8(s: string): Bytes {
  return enc.encode(s);
}

/** Concatenates byte arrays. */
export function cat(...parts: Bytes[]): Bytes {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** 4-byte big-endian length followed by the bytes (or the UTF-8 of a string). */
export function lp(x: Bytes | string): Bytes {
  const b = typeof x === "string" ? utf8(x) : x;
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
}

export function b64u(b: Bytes): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]!);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(s: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  const std = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(std);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toHex(b: Bytes): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i]!.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(s: string): Bytes {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function sha256(data: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

// ---- constants ----

export const LABEL = {
  commit: "fc-commit",
  sas: "fc-sas",
  pairCtx: "floconnect-pair-v1",
  wrapInfoQr: "floconnect-wrap-v1",
  wrapInfoManual: "floconnect-wrap-v2",
  wrapAadQr: "wrap",
  wrapAadManual: "wrap2",
  reportAad: "rep1",
  token: "fc-token",
} as const;

// ---- pairing code ----

export const CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * Canonical form of a typed code: upper-case, spaces and hyphens removed,
 * O->0, I->1, L->1 (Crockford). Returns null unless the result is 8 characters
 * of the alphabet. Both sides and the server use this before hashing or `ctx`.
 */
export function normalizeCode(input: string): string | null {
  const s = input.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  return /^[0-9A-HJKMNP-TV-Z]{8}$/.test(s) ? s : null;
}

// ---- canonical query ----

/** The only query fields that exist, in canonical (alphabetical) order. */
export const QUERY_KEYS = ["date", "from", "group_by", "limit", "range", "sort_by", "to", "view"] as const;
export type QueryKey = (typeof QUERY_KEYS)[number];
export type Query = Partial<Record<QueryKey, string | number>>;

function pct(s: string): string {
  let out = "";
  for (const b of utf8(s)) {
    const c = String.fromCharCode(b);
    out += /[A-Za-z0-9\-._~]/.test(c) ? c : "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

/**
 * Canonical query string. Rules (the same on every side):
 *  1. Only the eight QUERY_KEYS count. Any other key is ignored by every party.
 *  2. A value that is undefined, null or the empty string counts as absent.
 *  3. Numbers (`limit`) are written as decimal integers with no sign, leading
 *     zeros or exponent, so `5` and `"5"` are equal; a non-integer number throws.
 *  4. Keys are sorted by their byte order (the QUERY_KEYS order), written as
 *     `key=value`, joined by `&`, with no leading `?`. An empty query is "".
 *  5. Keys are ASCII. Values are percent-encoded from their UTF-8 bytes: every
 *     byte except A-Z a-z 0-9 `-` `.` `_` `~` becomes `%XX` (upper-case hex).
 */
export function canonicalQuery(query: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const k of QUERY_KEYS) {
    const v = query[k];
    if (v === undefined || v === null || v === "") continue;
    let s: string;
    if (typeof v === "number") {
      if (!Number.isSafeInteger(v) || v < 0) throw new Error(`bad number for ${k}`);
      s = String(v);
    } else if (typeof v === "string") {
      s = k === "limit" && /^[0-9]+$/.test(v) ? String(Number(v)) : v;
    } else {
      throw new Error(`bad value for ${k}`);
    }
    parts.push(`${k}=${pct(s)}`);
  }
  return parts.join("&");
}

/** SHA-256 of the canonical query (32 bytes), as used in the report AAD. */
export async function queryHash(query: Record<string, unknown>): Promise<Bytes> {
  return sha256(utf8(canonicalQuery(query)));
}

// ---- manual pairing: commitment, T, SAS ----

export interface PairCtxInput {
  proto: number;
  /** The caller's own configured server host, lower-case, with a port only if not 443. */
  host: string;
  storeId: string;
  deviceId: string;
  /** Canonical 8-character code (see normalizeCode). */
  code: string;
  deviceName: string;
  platform: string;
}

/** ctx = lp("floconnect-pair-v1") || lp(proto) || lp(host) || lp(store_id) || lp(device_id) || lp(code) || lp(device_name) || lp(platform). */
export function pairCtx(i: PairCtxInput): Bytes {
  return cat(
    lp(LABEL.pairCtx),
    lp(String(i.proto)),
    lp(i.host),
    lp(i.storeId),
    lp(i.deviceId),
    lp(i.code),
    lp(i.deviceName),
    lp(i.platform),
  );
}

/** C = SHA-256(lp("fc-commit") || ctx || lp(pkb) || lp(Nb)), 32 bytes. */
export async function commitment(ctx: Bytes, pkb: Bytes, nb: Bytes): Promise<Bytes> {
  return sha256(cat(lp(LABEL.commit), ctx, lp(pkb), lp(nb)));
}

/** T = SHA-256(ctx || lp(pka) || lp(pkb) || lp(Na) || lp(Nb)), 32 bytes. */
export async function transcriptHash(ctx: Bytes, pka: Bytes, pkb: Bytes, na: Bytes, nb: Bytes): Promise<Bytes> {
  return sha256(cat(ctx, lp(pka), lp(pkb), lp(na), lp(nb)));
}

/** SAS = u32be(SHA-256("fc-sas" || T)[0..4]) mod 10^6, as 6 digits with leading zeros. */
export async function sas(t: Bytes): Promise<string> {
  const h = await sha256(cat(utf8(LABEL.sas), t));
  const n = new DataView(h.buffer, h.byteOffset, 4).getUint32(0, false) % 1_000_000;
  return String(n).padStart(6, "0");
}

// ---- keys and AAD ----

/** key_id = b64u(SHA-256(K_dev)[0..8]). */
export async function keyId(kDev: Bytes): Promise<string> {
  return b64u((await sha256(kDev)).slice(0, 8));
}

/** QR route: salt = lp(store_id) || lp(key_id); info = "floconnect-wrap-v1". IKM is P. */
export function wrapSaltQr(storeId: string, kid: string): Bytes {
  return cat(lp(storeId), lp(kid));
}

/** QR route AAD = lp("wrap") || lp(store_id) || lp(key_id). */
export function wrapAadQr(storeId: string, kid: string): Bytes {
  return cat(lp(LABEL.wrapAadQr), lp(storeId), lp(kid));
}

/** Manual route AAD = lp("wrap2") || lp(store_id) || lp(device_id) || lp(key_id). Salt is T; IKM is the ECDH x-coordinate. */
export function wrapAadManual(storeId: string, deviceId: string, kid: string): Bytes {
  return cat(lp(LABEL.wrapAadManual), lp(storeId), lp(deviceId), lp(kid));
}

/** Report AAD = lp("rep1") || lp(store_id) || lp(device_id) || lp(key_id) || lp(rid) || lp(SHA-256(canonical query)). */
export async function reportAad(
  storeId: string,
  deviceId: string,
  kid: string,
  rid: string,
  query: Record<string, unknown>,
): Promise<Bytes> {
  return cat(lp(LABEL.reportAad), lp(storeId), lp(deviceId), lp(kid), lp(rid), lp(await queryHash(query)));
}

/**
 * Device token secret, derived (so the server stores only hashes):
 * b64u(SHA-256("fc-token" || lp(attempt_secret) || lp(device_id))). Used by the
 * server in the manual route only; clients never compute it.
 */
export async function manualTokenSecret(attemptSecret: string, deviceId: string): Promise<string> {
  return b64u(await sha256(cat(utf8(LABEL.token), lp(attemptSecret), lp(deviceId))));
}

// ---- wire shapes of the crypto fields ----

export const SIZES = { nonceGcm: 12, nonceSas: 16, pubkey: 65, kDev: 32, pSecret: 32, rid: 16, commit: 32 } as const;

/** True for an unpadded base64url string that decodes to exactly `len` bytes. */
export function isB64uLen(s: unknown, len: number): s is string {
  if (typeof s !== "string") return false;
  const expect = Math.ceil((len * 4) / 3);
  if (s.length !== expect || !/^[A-Za-z0-9_-]+$/.test(s)) return false;
  try {
    return fromB64u(s).length === len;
  } catch {
    return false;
  }
}

/** True for a plausible uncompressed P-256 point (length and 0x04 prefix only; the curve check happens on import). */
export function isPubkeyB64u(s: unknown): s is string {
  return isB64uLen(s, SIZES.pubkey) && fromB64u(s)[0] === 0x04;
}
