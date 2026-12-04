// Reference phone side, using WebCrypto only (what RevFlo has in a Capacitor webview).
// Test-only: it shows exactly what the phone must compute. Spec: docs/protocol.md.
import {
  SIZES,
  b64u,
  commitment,
  fromB64u,
  fromHex,
  keyId,
  pairCtx,
  reportAad,
  sas,
  toHex,
  transcriptHash,
  utf8,
  wrapAadManual,
  wrapAadQr,
  wrapSaltQr,
  type Bytes,
} from "../../shared/transcript.ts";

const subtle = crypto.subtle;
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

async function hkdf(ikm: Bytes, salt: Bytes, info: string): Promise<CryptoKey> {
  const base = await subtle.importKey("raw", ikm as BufferSource, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: utf8(info) as BufferSource },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

async function open(key: CryptoKey, nonce: Bytes, sealed: Bytes, aad: Bytes): Promise<Bytes> {
  return new Uint8Array(
    await subtle.decrypt({ name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 }, key, sealed as BufferSource),
  );
}

/** Splits `nonce(12) || ciphertext||tag` and opens it. */
async function openWrapped(w: CryptoKey, wrappedKey: string, aad: Bytes): Promise<Bytes> {
  const raw = fromB64u(wrappedKey);
  return open(w, raw.slice(0, SIZES.nonceGcm), raw.slice(SIZES.nonceGcm), aad);
}

/** Parses `flo://pair?s=..&p=..&k=..&h=..`. Returns null when malformed. */
export function parseQr(uri: string): { s: string; p: string; k: string; h: string } | null {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return null;
  }
  if (u.protocol !== "flo:" || u.hostname !== "pair") return null;
  const s = u.searchParams.get("s");
  const p = u.searchParams.get("p");
  const k = u.searchParams.get("k");
  const h = u.searchParams.get("h");
  return s && p && k && h ? { s, p, k, h } : null;
}

/** QR route: unwrap `wrapped_key` with P from the QR's `k=`. */
export async function unwrapQr(storeId: string, p: string, wrappedKey: string, kid: string): Promise<Bytes> {
  const w = await hkdf(fromB64u(p), wrapSaltQr(storeId, kid), "floconnect-wrap-v1");
  const kDev = await openWrapped(w, wrappedKey, wrapAadQr(storeId, kid));
  if ((await keyId(kDev)) !== kid) throw new Error("key_id does not match the unwrapped key");
  return kDev;
}

export interface Claimed {
  attemptId: string;
  attemptSecret: string;
  deviceId: string;
  commitHex: string;
}

/** Manual route, phone side. Holds the ephemeral key between `reveal` and `finish`. */
export class RefPhone {
  private ska!: CryptoKey;
  pka!: Bytes;
  na!: Bytes;
  private ctx!: Bytes;
  private t?: Bytes;
  private claimed!: Claimed;
  private storeId = "";
  /** Secrets this phone handled (b64u, hex, base64), so tests can prove the server never saw them. */
  readonly secrets: string[] = [];

  private note(...parts: Bytes[]): void {
    for (const p of parts) this.secrets.push(b64u(p), toHex(p), Buffer.from(p).toString("base64"));
  }

  readonly host: string;
  readonly deviceName: string;
  readonly platform: string;
  readonly proto: number;

  // Plain fields (no parameter properties) so Node can run this file directly via type stripping.
  constructor(host: string, deviceName = "Test Phone", platform = "android", proto = 1) {
    this.host = host;
    this.deviceName = deviceName;
    this.platform = platform;
    this.proto = proto;
  }

  /** After `claim` returned: build ctx and the ephemeral key. */
  async afterClaim(storeId: string, code: string, claimed: Claimed): Promise<{ pka: string; na: string }> {
    this.storeId = storeId;
    this.claimed = claimed;
    this.ctx = pairCtx({
      proto: this.proto,
      host: this.host,
      storeId,
      deviceId: claimed.deviceId,
      code,
      deviceName: this.deviceName,
      platform: this.platform,
    });
    const kp = (await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    this.ska = kp.privateKey;
    const jwk = (await subtle.exportKey("jwk", kp.privateKey)) as JsonWebKey;
    this.secrets.push(jwk.d!);
    this.pka = new Uint8Array((await subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
    this.na = rand(SIZES.nonceSas);
    return { pka: b64u(this.pka), na: b64u(this.na) };
  }

  /** After `reveal` returned (pkb, nb): verify the commitment, return the 6-digit number. Throws `commit_mismatch`. */
  async onReveal(pkbB64: string, nbB64: string): Promise<string> {
    const pkb = fromB64u(pkbB64);
    const nb = fromB64u(nbB64);
    if (pkb.length !== SIZES.pubkey || pkb[0] !== 4 || nb.length !== SIZES.nonceSas) throw new Error("bad reveal");
    const c = await commitment(this.ctx, pkb, nb);
    if (toHex(c) !== this.claimed.commitHex) throw new Error("commit_mismatch");
    this.t = await transcriptHash(this.ctx, this.pka, pkb, this.na, nb);
    this.pkb = pkb;
    return sas(this.t);
  }
  private pkb?: Bytes;

  /** After `finish` returned `wrapped_key` + `key_id`: derive W from ECDH and unwrap K_dev. */
  async unwrap(wrappedKey: string, kid: string): Promise<Bytes> {
    if (!this.t || !this.pkb) throw new Error("not revealed");
    const pkb = await subtle.importKey("raw", this.pkb as BufferSource, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const z = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pkb } as any, this.ska, 256));
    const w = await hkdf(z, this.t, "floconnect-wrap-v2");
    const kDev = await openWrapped(w, wrappedKey, wrapAadManual(this.storeId, this.claimed.deviceId, kid));
    if ((await keyId(kDev)) !== kid) throw new Error("key_id does not match the unwrapped key");
    this.note(kDev, z);
    return kDev;
  }
}

/** A fresh random request id: 128 bits, unpadded base64url (22 characters). */
export function newRid(): string {
  return b64u(rand(SIZES.rid));
}

export const MAX_REPORT_AGE_MS = 5 * 60 * 1000;

/**
 * Verifies and decrypts a report reply. Throws on any mismatch (wrong rid, query,
 * device, store, key, tampered bytes) or when `generated_at` is over 5 minutes old.
 */
export async function decryptReport(
  kDev: Bytes,
  ctx: { storeId: string; deviceId: string; keyId: string; rid: string; query: Record<string, unknown>; now?: number },
  reply: { enc?: number; kid?: string; n?: string; ct?: string },
): Promise<any> {
  if (reply.enc !== 1 || reply.kid !== ctx.keyId || typeof reply.n !== "string" || typeof reply.ct !== "string") throw new Error("bad envelope");
  const key = await subtle.importKey("raw", kDev as BufferSource, "AES-GCM", false, ["decrypt"]);
  const aad = await reportAad(ctx.storeId, ctx.deviceId, ctx.keyId, ctx.rid, ctx.query);
  const plain = await open(key, fromB64u(reply.n), fromB64u(reply.ct), aad);
  const body = JSON.parse(new TextDecoder().decode(plain));
  const generatedAt = Date.parse(body?.result?.meta?.generated_at);
  if (!Number.isFinite(generatedAt)) throw new Error("missing generated_at");
  if ((ctx.now ?? Date.now()) - generatedAt > MAX_REPORT_AGE_MS) throw new Error("report too old");
  return body;
}

export { fromHex };
