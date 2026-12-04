import { runInDurableObject } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { PROTO, type EnrollReply, type HelloPayload } from "../shared/protocol.ts";

const ORIGIN = "https://connect.test";
let ipCounter = 0;

/** A fresh client IP, so per-IP rate limits never leak between tests. */
export function freshIp(): string {
  ipCounter += 1;
  return `10.1.${Math.floor(ipCounter / 250)}.${(ipCounter % 250) + 1}`;
}

export function call(path: string, init: RequestInit & { ip?: string } = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("CF-Connecting-IP", init.ip ?? freshIp());
  return exports.default.fetch(new Request(ORIGIN + path, { ...init, headers }));
}

export async function enroll(ip?: string): Promise<EnrollReply> {
  const res = await call("/v1/enroll", {
    method: "POST",
    ip,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proto: PROTO, product: "flocafe", app_version: "1.2.3", name: "Test Cafe" }),
  });
  if (res.status !== 201) throw new Error(`enroll failed: ${res.status} ${await res.text()}`);
  return res.json();
}

export function stubFor(storeId: string) {
  return env.STORE_ROOM.getByName(storeId);
}

export const HELLO: HelloPayload = {
  proto: PROTO,
  app: "flocafe",
  app_version: "1.2.3",
  report_contract: [1],
  profile: { name: "Test Cafe", currency: "USD", symbol: "$", locale: "en-US", timezone: "UTC", business_day_start: "04:00" },
};

export interface TestSocket {
  ws: WebSocket;
  messages: string[];
  closed: Promise<{ code: number; reason: string }>;
  next(): Promise<string>;
  send(text: string): void;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Retries once when a fixed one-minute Workers rate-limit window straddles a clock minute boundary. */
export async function inOneMinute(check: () => Promise<void>): Promise<void> {
  for (let i = 0; ; i++) {
    const start = Math.floor(Date.now() / 60_000);
    try {
      return await check();
    } catch (e) {
      if (i >= 2 || start === Math.floor(Date.now() / 60_000)) throw e;
    }
  }
}

/** Opens the POS socket. Throws the HTTP response if the upgrade is refused. */
export async function connectPos(credential: string, query = `proto=${PROTO}`): Promise<TestSocket> {
  const res = await call(`/v1/pos/connect?${query}`, {
    headers: { Upgrade: "websocket", Authorization: `Bearer ${credential}` },
  });
  if (res.status !== 101 || !res.webSocket) throw res;
  const ws = res.webSocket;
  const messages: string[] = [];
  const waiters: Array<(m: string) => void> = [];
  ws.addEventListener("message", (e) => {
    const data = String(e.data);
    const w = waiters.shift();
    if (w) w(data);
    else messages.push(data);
  });
  const closed = new Promise<{ code: number; reason: string }>((resolve) => {
    ws.addEventListener("close", (e) => {
      resolve({ code: e.code, reason: e.reason });
      try {
        ws.close(e.code >= 1000 && e.code !== 1005 && e.code !== 1006 ? e.code : 1000);
      } catch {
        // already closed
      }
    });
  });
  ws.accept();
  return {
    ws,
    messages,
    closed,
    next: () =>
      new Promise<string>((resolve, reject) => {
        const queued = messages.shift();
        if (queued !== undefined) return resolve(queued);
        const t = setTimeout(() => reject(new Error("timed out waiting for message")), 3000);
        waiters.push((m) => {
          clearTimeout(t);
          resolve(m);
        });
      }),
    send: (text) => ws.send(text),
  };
}

export async function sendHello(sock: TestSocket, payload: unknown = HELLO, id = "h1"): Promise<any> {
  sock.send(JSON.stringify({ v: 1, id, type: "hello", payload }));
  return JSON.parse(await sock.next());
}

/** Test-only: run SQL inside a store's Durable Object (inspect or age rows). */
export function doSql(storeId: string, query: string, ...params: unknown[]): Promise<any[]> {
  return runInDurableObject(stubFor(storeId), async (_instance, state) => state.storage.sql.exec(query, ...(params as any[])).toArray());
}

/** Test-only: run a function against the live StoreRoom instance (untyped, so tests can reach private members). */
export function inDo<R>(storeId: string, fn: (instance: any) => R | Promise<R>): Promise<R> {
  return runInDurableObject(stubFor(storeId), async (instance) => fn(instance)) as Promise<R>;
}

/** Test-only: age the open pairing session so it counts as expired (code and QR), in the DO and in D1. */
export async function expireSession(storeId: string): Promise<void> {
  await doSql(storeId, "UPDATE pairing SET expires_at = 1");
  await env.DB.prepare("UPDATE pairing_codes SET expires_at = 1 WHERE store_id = ?1").bind(storeId).run();
}

/** Test-only: make the active attempt's deadline pass. */
export async function expireAttempt(storeId: string): Promise<void> {
  await doSql(storeId, "UPDATE attempt SET deadline = 1");
}
