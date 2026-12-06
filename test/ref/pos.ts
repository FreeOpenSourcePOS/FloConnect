// Reference POS side, using Node `crypto` only (what FloCafe's Electron main process has).
// Test-only: it shows exactly what a POS must compute. Spec: docs/protocol.md.
import { createCipheriv, createDecipheriv, createECDH, createHash, hkdfSync, randomBytes } from "node:crypto";
import { LIMITS } from "../../shared/protocol.ts";
import {
  SIZES,
  b64u,
  canonicalQuery,
  commitment,
  fromB64u,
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

function gcmSeal(key: Bytes, plaintext: Bytes, aad: Bytes): { nonce: Bytes; sealed: Bytes } {
  const nonce = randomBytes(SIZES.nonceGcm);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  const sealed = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return { nonce: new Uint8Array(nonce), sealed: new Uint8Array(sealed) };
}

export function gcmOpen(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes): Bytes {
  const d = createDecipheriv("aes-256-gcm", key, nonce);
  d.setAAD(aad);
  d.setAuthTag(sealed.slice(sealed.length - 16));
  return new Uint8Array(Buffer.concat([d.update(sealed.slice(0, sealed.length - 16)), d.final()]));
}

/** What the POS remembers per paired device. */
export interface DeviceKey {
  kDev: Bytes;
  keyId: string;
}

export class RefPos {
  /** K_dev by device_id (after pairing completes) and by key_id (before the device_id is known). */
  readonly keys = new Map<string, DeviceKey>();
  readonly pendingByKid = new Map<string, DeviceKey>();
  /** Every secret this POS handled (b64u and hex), so tests can prove the server never saw them. */
  readonly secrets: string[] = [];

  private note(...parts: Bytes[]): void {
    for (const p of parts) this.secrets.push(b64u(p), toHex(p), Buffer.from(p).toString("base64"));
  }

  readonly storeId: string;
  readonly host: string;
  readonly proto: number;

  // Plain fields (no parameter properties) so Node can run this file directly via type stripping.
  constructor(storeId: string, host: string, proto = 1) {
    this.storeId = storeId;
    this.host = host;
    this.proto = proto;
  }

  // ---- QR route ----

  /** Makes K_dev and P, wraps K_dev under P. `qrSuffix` is appended to the server's `qr` as `&k=...`. */
  async openQr(): Promise<{ wrappedKey: string; keyId: string; k: string }> {
    const kDev = new Uint8Array(randomBytes(SIZES.kDev));
    const p = new Uint8Array(randomBytes(SIZES.pSecret));
    const kid = await keyId(kDev);
    const w = new Uint8Array(hkdfSync("sha256", p, wrapSaltQr(this.storeId, kid), "floconnect-wrap-v1", 32));
    const { nonce, sealed } = gcmSeal(w, kDev, wrapAadQr(this.storeId, kid));
    this.pendingByKid.set(kid, { kDev, keyId: kid });
    this.note(kDev, p);
    return { wrappedKey: b64u(new Uint8Array([...nonce, ...sealed])), keyId: kid, k: b64u(p) };
  }

  /** Grace deadlines for newly-approved manual keys before `finish` delivers their token. */
  private manualGraceUntil = new Map<string, number>();

  /** Binds the pending K_dev to the device the server reported in `device.event`. */
  bindQrDevice(deviceId: string, kid: string): void {
    const k = this.pendingByKid.get(kid);
    if (!k) throw new Error("unknown key_id");
    this.keys.set(deviceId, k);
    this.pendingByKid.delete(kid);
    this.manualGraceUntil.delete(deviceId);
  }

  /** Marks an already-bound manual device as delivered so later reconnect reconciliation does not keep it past revocation. */
  markDelivered(deviceId: string): void {
    this.manualGraceUntil.delete(deviceId);
  }

  /**
   * Reconciles local keys against the active device list returned in `hello` (or `devices.list`):
   * binds pending QR keys whose `key_id` now belongs to an active device, and removes keys absent
   * from the server list (preserving newly-approved manual keys during their grace window).
   */
  reconcileDevices(devices: ReadonlyArray<{ device_id: string; key_id: string }>): boolean {
    const now = this.now();
    const known = new Set<string>();
    let changed = false;
    for (const d of devices) {
      if (typeof d?.device_id !== "string" || typeof d?.key_id !== "string") continue;
      known.add(d.device_id);
      if (!this.keys.has(d.device_id) && this.pendingByKid.has(d.key_id)) {
        this.bindQrDevice(d.device_id, d.key_id);
        changed = true;
      } else if (this.keys.has(d.device_id)) {
        this.manualGraceUntil.delete(d.device_id);
      }
    }
    for (const id of [...this.keys.keys()]) {
      if (known.has(id)) continue;
      const graceUntil = this.manualGraceUntil.get(id) ?? 0;
      if (now < graceUntil) continue;
      this.keys.delete(id);
      this.manualGraceUntil.delete(id);
      changed = true;
    }
    return changed;
  }

  // ---- manual route ----
  //
  // The POS enforces its own pairing limits (docs/protocol.md 5.2). The server's limits mean nothing
  // against a malicious relay, which could otherwise re-roll its keys until the numbers match:
  //   1. `pair.claim` is accepted only while the session this POS opened with `pair.open` is live.
  //   2. One outstanding attempt at a time; a prompt on screen is never replaced.
  //   3. At most 3 attempts per code, counted here; then the code is burned locally.
  //   4. At most `LIMITS.posClaimsPerDay` claims in any 24 h, over all codes.
  //   5. An attempt lives 120 s on this side too, whatever the server says.
  // A real POS keeps these counters in memory plus a persisted daily log.

  /** Test hook: the clock. */
  now: () => number = () => Date.now();

  private session: { code: string; expiresAt: number; claims: number } | null = null;
  private claimLog: number[] = [];

  private attempts = new Map<
    string,
    {
      deviceId: string;
      code: string;
      deviceName: string;
      platform: string;
      ecdh: ReturnType<typeof createECDH>;
      pkb: Bytes;
      nb: Bytes;
      ctx: Bytes;
      deadline: number;
      revealing?: boolean;
      revealed?: { pka: Bytes; na: Bytes; t: Bytes };
    }
  >();

  /** Call with the `pair.open` reply: this is the only thing that makes `pair.claim` acceptable. */
  sessionOpened(code: string, expiresAt: number): void {
    this.attempts.clear(); // a new session aborts any undecided attempt (the server does the same)
    const now = this.now();
    const maxExpiry = now + LIMITS.pairTtlMs;
    const clamped = typeof expiresAt === "number" && Number.isFinite(expiresAt) ? Math.min(expiresAt, maxExpiry) : 0;
    this.session = clamped > now ? { code, expiresAt: clamped, claims: 0 } : null;
  }

  /** The socket dropped: an undecided attempt is over, but the code's counters and the daily log stay. */
  onSocketLost(): void {
    this.attempts.clear();
  }

  /** Test hook: the 120 s attempt deadline has passed. */
  expireAttempts(): void {
    this.attempts.clear();
  }

  private liveAttempts(): void {
    const now = this.now();
    for (const [id, a] of this.attempts) if (a.deadline <= now) this.attempts.delete(id);
  }

  /** `pair.claim`: check the POS-side limits, make the ephemeral key and nonce, return the commitment (hex). */
  async onClaim(a: { attemptId: string; deviceId: string; deviceName: string; platform: string }): Promise<string> {
    const now = this.now();
    const s = this.session;
    if (!s || !(s.expiresAt > now)) {
      this.session = null;
      throw new Error("no open pairing session");
    }
    if (!/^[0-9a-f]{40}$/.test(a.attemptId) || !a.attemptId.startsWith(this.storeId) || !/^[0-9a-f]{16}$/.test(a.deviceId)) throw new Error("bad claim");
    this.liveAttempts();
    if (this.attempts.size > 0) throw new Error("an attempt is already outstanding"); // never replace a prompt on screen
    if (s.claims >= LIMITS.maxAttemptsPerCode) {
      this.session = null; // burn the code locally
      throw new Error("code used up");
    }
    this.claimLog = this.claimLog.filter((t) => t > now - 86_400_000);
    if (this.claimLog.length >= LIMITS.posClaimsPerDay) throw new Error("daily pairing limit reached");
    s.claims += 1;
    this.claimLog.push(now);

    const code = s.code; // the POS's own code, never one supplied by the server
    const ecdh = createECDH("prime256v1");
    ecdh.generateKeys();
    const pkb = new Uint8Array(ecdh.getPublicKey());
    const nb = new Uint8Array(randomBytes(SIZES.nonceSas));
    const ctx = pairCtx({
      proto: this.proto,
      host: this.host,
      storeId: this.storeId,
      deviceId: a.deviceId,
      code,
      deviceName: a.deviceName,
      platform: a.platform,
    });
    this.attempts.set(a.attemptId, { deviceId: a.deviceId, code, deviceName: a.deviceName, platform: a.platform, ecdh, pkb, nb, ctx, deadline: now + LIMITS.attemptDeadlineMs });
    return toHex(await commitment(ctx, pkb, nb));
  }

  /** `pair.reveal`: accept only the FIRST (pka, Na) per attempt; return (pkb, nb) and the number to show. */
  async onReveal(attemptId: string, pkaB64: string, naB64: string): Promise<{ pkb: string; nb: string; sas: string }> {
    this.liveAttempts();
    const a = this.attempts.get(attemptId);
    if (!a) throw new Error("unknown attempt");
    if (a.revealing || a.revealed) throw new Error("already revealed");
    const pka = fromB64u(pkaB64);
    const na = fromB64u(naB64);
    if (pka.length !== SIZES.pubkey || pka[0] !== 4 || na.length !== SIZES.nonceSas) throw new Error("bad reveal");
    a.revealing = true;
    const t = await transcriptHash(a.ctx, pka, a.pkb, na, a.nb);
    const digits = await sas(t);
    if (this.attempts.get(attemptId) !== a) throw new Error("unknown attempt");
    a.revealed = { pka, na, t };
    return { pkb: b64u(a.pkb), nb: b64u(a.nb), sas: digits };
  }

  /** The owner tapped Approve: make K_dev, wrap it under HKDF(ECDH), return the `pair.decision` fields. */
  async approve(attemptId: string): Promise<{ wrappedKey: string; keyId: string }> {
    this.liveAttempts();
    const a = this.attempts.get(attemptId);
    if (!a?.revealed) throw new Error("not revealed");
    this.session = null; // approve burns the code (the server does too)
    const kDev = new Uint8Array(randomBytes(SIZES.kDev));
    const kid = await keyId(kDev);
    const z = new Uint8Array(a.ecdh.computeSecret(a.revealed.pka));
    const w = new Uint8Array(hkdfSync("sha256", z, a.revealed.t, "floconnect-wrap-v2", 32));
    const { nonce, sealed } = gcmSeal(w, kDev, wrapAadManual(this.storeId, a.deviceId, kid));
    this.keys.set(a.deviceId, { kDev, keyId: kid }); // bound to device_id at once
    this.manualGraceUntil.set(a.deviceId, this.now() + LIMITS.attemptDeadlineMs + 30_000);
    this.note(kDev, z, w, new Uint8Array(a.ecdh.getPrivateKey()));
    this.attempts.delete(attemptId); // ephemeral private key is dropped
    return { wrappedKey: b64u(new Uint8Array([...nonce, ...sealed])), keyId: kid };
  }

  reject(attemptId: string): void {
    this.attempts.delete(attemptId);
    this.session = null; // reject burns the code
  }

  // ---- reports ----

  /** Answers `report.get`: encrypts `{result}` for the device, or throws if the device has no key. */
  async encryptReport(req: { rid: string; device_id: string; kid?: string; query: Record<string, unknown> }, result: unknown): Promise<{ enc: 1; kid: string; n: string; ct: string }> {
    const key = this.keys.get(req.device_id);
    if (!key) throw new Error("no key for device");
    if (req.kid !== undefined && req.kid !== key.keyId) throw new Error("kid mismatch");
    const aad = await reportAad(this.storeId, req.device_id, key.keyId, req.rid, req.query);
    const { nonce, sealed } = gcmSeal(key.kDev, utf8(JSON.stringify({ result })), aad);
    return { enc: 1, kid: key.keyId, n: b64u(nonce), ct: b64u(sealed) };
  }

  /** Called on `device.revoke` / `device.event revoked`. */
  forget(deviceId: string): void {
    this.keys.delete(deviceId);
    this.manualGraceUntil.delete(deviceId);
  }

  static sha256Hex(s: string): string {
    return createHash("sha256").update(s).digest("hex");
  }

  static canonical(query: Record<string, unknown>): string {
    return canonicalQuery(query);
  }
}
