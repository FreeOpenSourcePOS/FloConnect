// Test harness: a reference POS that drives the real Worker over a WebSocket, and a phone HTTP client.
import { LIMITS } from "../../shared/protocol.ts";
import { b64u, fromB64u, type Bytes } from "../../shared/transcript.ts";
import { call, connectPos, enroll, freshIp, HELLO, sleep, type TestSocket } from "../helpers.ts";
import { RefPhone, decryptReport, newRid, parseQr, unwrapQr } from "./phone.ts";
import { RefPos } from "./pos.ts";

export const HOST = "connect.test";

export interface PosOptions {
  /** How the POS answers `report.get`. */
  reports?: "answer" | "silent";
}

/** A POS that holds a real socket to the Worker, with the reference crypto behind it. */
export class TestPos {
  storeId = "";
  credential = "";
  sock!: TestSocket;
  crypto!: RefPos;
  reports: "answer" | "silent" = "answer";
  /** Report requests the POS received (to prove a revoked device never reaches it). */
  readonly reportRequests: Array<{ rid: string; device_id: string; query: Record<string, unknown> }> = [];
  readonly events: Array<{ kind: string; device: { device_id: string; key_id: string } }> = [];
  code = "";
  attemptId = "";
  /** The 6-digit number the POS shows after `pair.reveal`. */
  sas: string | null = null;
  claimRequest: { device_name: string; platform: string } | null = null;
  result: unknown = { report_contract_version: 1, basis: "daily-sales-export", total: 1234.5 };
  /** Test hooks: change what the POS encrypts for, answer with raw bytes, or backdate `generated_at`. */
  tamper?: (req: { rid: string; device_id: string; kid?: string; query: Record<string, unknown> }) => { rid: string; device_id: string; kid?: string; query: Record<string, unknown> };
  rawReport?: (req: unknown) => { ok: true; payload: unknown } | { ok: false; code: string; status: number };
  generatedAt: () => string = () => new Date().toISOString();
  /** Test hook: return a frame (object or string) to send instead of the normal answer to a server request. */
  override?: (req: { id: string; type: string; payload: any }) => unknown;
  private rpcs = new Map<string, (r: any) => void>();
  private seq = 0;

  static async start(opts: PosOptions = {}): Promise<TestPos> {
    const pos = new TestPos();
    const e = await enroll();
    pos.storeId = e.store_id;
    pos.credential = e.credential;
    pos.reports = opts.reports ?? "answer";
    pos.crypto = new RefPos(e.store_id, HOST);
    await pos.connect();
    return pos;
  }

  async connect(): Promise<void> {
    this.crypto.onSocketLost(); // a new socket: no attempt survives on the POS side
    this.sock = await connectPos(this.credential);
    this.sock.ws.addEventListener("message", (e) => void this.onMessage(String(e.data)));
    const r = await this.rpc("hello", HELLO);
    if (!r.ok) throw new Error("hello failed " + JSON.stringify(r));
    if (Array.isArray(r.payload?.devices)) this.crypto.reconcileDevices(r.payload.devices);
    // The real POS pings every 30 s; the test windows are scaled down (OFFLINE_AFTER_MS is 600).
    this.pinger = setInterval(() => {
      try {
        this.sock.send("ping");
      } catch {
        // closed
      }
    }, 150);
  }

  private pinger?: ReturnType<typeof setInterval>;

  close(): void {
    clearInterval(this.pinger);
    try {
      this.sock.ws.close(1000);
    } catch {
      // already closed
    }
  }

  rpc(type: string, payload: unknown): Promise<any> {
    const id = `t${++this.seq}`;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`no reply to ${type}`)), 4000);
      this.rpcs.set(id, (r) => {
        clearTimeout(t);
        resolve(r);
      });
      this.sock.send(JSON.stringify({ v: 1, id, type, payload }));
    });
  }

  private reply(id: string, payload: unknown): void {
    this.sock.send(JSON.stringify({ v: 1, type: "reply", re: id, ok: true, payload }));
  }

  private replyError(id: string, code: string, status: number): void {
    this.sock.send(JSON.stringify({ v: 1, type: "reply", re: id, ok: false, error: { code, message: code, status } }));
  }

  private async onMessage(text: string): Promise<void> {
    if (text === "pong") return;
    const m = JSON.parse(text);
    if (m.type === "reply") return void this.rpcs.get(m.re)?.(m);
    const p = m.payload;
    // Test hook: answer a server request with raw bytes of the test's choosing.
    const raw = this.override?.(m);
    if (raw !== undefined) return this.sock.send(typeof raw === "string" ? raw : JSON.stringify(raw));
    try {
      switch (m.type) {
        case "pair.claim": {
          this.attemptId = p.attempt_id;
          this.sas = null;
          this.claimRequest = { device_name: p.device_name, platform: p.platform };
          const commit = await this.crypto.onClaim({ attemptId: p.attempt_id, deviceId: p.device_id, deviceName: p.device_name, platform: p.platform });
          return this.reply(m.id, { commit });
        }
        case "pair.reveal": {
          const r = await this.crypto.onReveal(p.attempt_id, p.pka, p.na);
          this.sas = r.sas;
          return this.reply(m.id, { pkb: r.pkb, nb: r.nb });
        }
        case "device.event": {
          this.events.push(p);
          if (p.kind === "paired") {
            try {
              this.crypto.bindQrDevice(p.device.device_id, p.device.key_id);
            } catch {
              // manual route: already bound at approve
              this.crypto.markDelivered(p.device.device_id);
            }
          } else this.crypto.forget(p.device.device_id);
          return;
        }
        case "report.get": {
          this.reportRequests.push({ rid: p.rid, device_id: p.device_id, query: p.query });
          if (this.reports === "silent") return;
          if (this.rawReport) {
            const raw = this.rawReport(p);
            return raw.ok ? this.reply(m.id, raw.payload) : this.replyError(m.id, raw.code, raw.status);
          }
          try {
            const req = this.tamper ? this.tamper({ ...p }) : { ...p };
            return this.reply(m.id, await this.crypto.encryptReport(req, { ...(this.result as object), meta: { generated_at: this.generatedAt() } }));
          } catch {
            return this.replyError(m.id, "no_key", 404);
          }
        }
        default:
          return this.replyError(m.id, "unknown_type", 400);
      }
    } catch {
      this.replyError(m.id, "bad_request", 400);
    }
  }

  // ---- owner actions ----

  /** Opens a pairing session. Returns the code and the full QR (with `k=`). */
  async openPairing(revokeAll = false): Promise<{ code: string; qr: string; expiresAt: number }> {
    const q = await this.crypto.openQr();
    const r = await this.rpc("pair.open", { wrapped_key: q.wrappedKey, key_id: q.keyId, ...(revokeAll ? { revoke_all: true } : {}) });
    if (!r.ok) throw new Error("pair.open failed " + JSON.stringify(r));
    this.code = r.payload.code;
    this.crypto.sessionOpened(r.payload.code, r.payload.expires_at);
    return { code: r.payload.code, qr: `${r.payload.qr}&k=${q.k}`, expiresAt: r.payload.expires_at };
  }

  async decide(approve: boolean): Promise<any> {
    if (!approve) {
      this.crypto.reject(this.attemptId);
      return this.rpc("pair.decision", { attempt_id: this.attemptId, approve: false });
    }
    const w = await this.crypto.approve(this.attemptId);
    return this.rpc("pair.decision", { attempt_id: this.attemptId, approve: true, wrapped_key: w.wrappedKey, key_id: w.keyId });
  }

  async waitSas(): Promise<string> {
    for (let i = 0; i < 200 && this.sas === null; i++) await sleep(10);
    if (this.sas === null) throw new Error("POS never showed a number");
    return this.sas;
  }
}

// ---- phone side over HTTP ----

export interface Paired {
  token: string;
  deviceId: string;
  storeId: string;
  keyId: string;
  kDev: Bytes;
  generation: number;
}

export class Phone {
  constructor(
    readonly ip = freshIp(),
    readonly name = "Test Phone",
    readonly platform = "android",
  ) {}

  api(path: string, init: RequestInit = {}, token?: string, headers: Record<string, string> = {}): Promise<Response> {
    return call(`/api${path}`, {
      ...init,
      ip: this.ip,
      headers: { "X-Flo-Proto": "1", "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    });
  }

  post(path: string, body: unknown, token?: string): Promise<Response> {
    return this.api(path, { method: "POST", body: JSON.stringify(body) }, token);
  }

  ident() {
    return { device_name: this.name, platform: this.platform, app_version: "1.0.0" };
  }

  /** QR route: scan, redeem, unwrap. */
  async pairByQr(qr: string): Promise<Paired> {
    const parsed = parseQr(qr);
    if (!parsed) throw new Error("bad QR");
    const res = await this.post("/pairing/redeem", { store_id: parsed.s, p: parsed.p, ...this.ident() });
    if (res.status !== 200) throw new Error(`redeem ${res.status} ${await res.text()}`);
    const b: any = await res.json();
    const kDev = await unwrapQr(parsed.s, parsed.k, b.wrapped_key, b.key_id);
    return { token: b.device_token, deviceId: b.device_token.split("_")[3], storeId: parsed.s, keyId: b.key_id, kDev, generation: b.generation };
  }

  /** Manual route up to the point where the number is shown. */
  async startManual(code: string, host = HOST): Promise<ManualPairing> {
    const res = await this.post("/pairing/claim", { code, ...this.ident() });
    if (res.status !== 200) throw res;
    const c: any = await res.json();
    const phone = new RefPhone(host, this.name, this.platform);
    const storeId: string = c.store.id;
    const { pka, na } = await phone.afterClaim(storeId, code.toUpperCase(), { attemptId: c.attempt_id, attemptSecret: c.attempt_secret, deviceId: c.device_id, commitHex: c.commit });
    const rv = await this.post("/pairing/reveal", { attempt_id: c.attempt_id, attempt_secret: c.attempt_secret, pka, na });
    if (rv.status !== 200) throw rv;
    const r: any = await rv.json();
    const sas = await phone.onReveal(r.pkb, r.nb);
    return new ManualPairing(this, phone, c, storeId, sas);
  }

  /** Reads a report: random rid, relay, decrypt and verify. */
  async report(p: Paired, query: Record<string, string | number>, opts: { rid?: string } = {}): Promise<{ res: Response; rid: string; body?: any }> {
    const rid = opts.rid ?? newRid();
    const qs = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])).toString();
    const res = await this.api(`/stores/${p.storeId}/live/report?${qs}`, { method: "GET" }, p.token, { "X-Flo-Rid": rid });
    return { res, rid };
  }

  async reportDecrypted(p: Paired, query: Record<string, string | number>): Promise<any> {
    const { res, rid } = await this.report(p, query);
    if (res.status !== 200) throw new Error(`report ${res.status} ${await res.text()}`);
    return decryptReport(p.kDev, { storeId: p.storeId, deviceId: p.deviceId, keyId: p.keyId, rid, query }, (await res.json()) as any);
  }

  summary(p: Paired): Promise<Response> {
    return this.api(`/stores/${p.storeId}/summary`, {}, p.token);
  }
}

export class ManualPairing {
  constructor(
    readonly phone: Phone,
    readonly ref: RefPhone,
    readonly claim: { attempt_id: string; attempt_secret: string; device_id: string },
    readonly storeId: string,
    readonly sas: string,
  ) {}

  /** One `finish` call (the server long-polls up to FINISH_POLL_MS). */
  finishOnce(): Promise<Response> {
    return this.phone.post("/pairing/finish", { attempt_id: this.claim.attempt_id, attempt_secret: this.claim.attempt_secret });
  }

  /** Polls like the app: retry on a non-final 408, then unwrap. */
  async finish(): Promise<Paired> {
    for (let i = 0; i < 5; i++) {
      const res = await this.finishOnce();
      if (res.status === 408) {
        const e: any = await res.json();
        if (e.error.final) throw new Error("pair_timeout final");
        continue;
      }
      if (res.status !== 200) throw new Error(`finish ${res.status} ${await res.text()}`);
      const b: any = await res.json();
      const kDev = await this.ref.unwrap(b.wrapped_key, b.key_id);
      return { token: b.device_token, deviceId: this.claim.device_id, storeId: this.storeId, keyId: b.key_id, kDev, generation: b.generation };
    }
    throw new Error("finish: no decision");
  }
}

export { b64u, fromB64u, LIMITS };
