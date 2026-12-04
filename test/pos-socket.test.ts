import { env } from "cloudflare:workers";
import { evictDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { CloseCode } from "../shared/protocol.ts";
import { call, connectPos, enroll, freshIp, HELLO, inOneMinute, sendHello, sleep, stubFor } from "./helpers.ts";

async function refused(p: Promise<unknown>): Promise<Response> {
  try {
    await p;
  } catch (e) {
    if (e instanceof Response) return e;
    throw e;
  }
  throw new Error("expected the upgrade to be refused");
}

describe("POS socket: auth and versioning", () => {
  it("refuses a missing, malformed or wrong credential", async () => {
    const { store_id, credential } = await enroll();
    const upgrade = { Upgrade: "websocket" };
    expect((await call("/v1/pos/connect?proto=1", { headers: upgrade })).status).toBe(401);
    expect((await call("/v1/pos/connect?proto=1", { headers: { ...upgrade, Authorization: "Bearer nope" } })).status).toBe(401);
    const wrong = `flo_cn_${store_id}_${"B".repeat(43)}`;
    expect((await call("/v1/pos/connect?proto=1", { headers: { ...upgrade, Authorization: `Bearer ${wrong}` } })).status).toBe(401);
    expect((await call("/v1/pos/connect?proto=1", { headers: { Authorization: `Bearer ${credential}` } })).status).toBe(400);
  });

  it("answers 429 once an IP piles up failed credentials", async () => {
    await inOneMinute(async () => {
      const ip = freshIp();
      const headers = { Upgrade: "websocket", Authorization: "Bearer nope" };
      let last = 0;
      for (let i = 0; i < 25; i++) last = (await call("/v1/pos/connect?proto=1", { headers, ip })).status;
      expect(last).toBe(429);
    });
  });

  it("returns 426 on the upgrade when proto is below the minimum", async () => {
    const { credential } = await enroll();
    const res = await refused(connectPos(credential, "proto=0"));
    expect(res.status).toBe(426);
    expect(((await res.json()) as any).error).toMatchObject({ code: "pos_update_required", min_version: "1.0.0" });
    expect((await refused(connectPos(credential, "proto=abc"))).status).toBe(400);
  });

  it("closes with 4426 after upgrade when hello carries an old proto", async () => {
    const { credential } = await enroll();
    const sock = await connectPos(credential);
    sock.send(JSON.stringify({ v: 1, id: "h", type: "hello", payload: { ...HELLO, proto: 0 } }));
    const reply = JSON.parse(await sock.next());
    expect(reply.error).toMatchObject({ code: "pos_update_required", status: 426 });
    expect((await sock.closed).code).toBe(CloseCode.UpdateRequired);
    expect(await stubFor((await enroll()).store_id).connection()).toBe("store_offline");
  });
});

describe("POS socket: hello and liveness", () => {
  it("answers hello, keeps the profile and updates the directory once", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    const reply = await sendHello(sock);
    expect(reply).toMatchObject({ v: 1, type: "reply", re: "h1", ok: true, payload: { min_proto: 1 } });
    expect(reply.payload.server_time).toBeGreaterThan(0);

    const row = await env.DB.prepare("SELECT last_connect_at, app_version FROM stores WHERE store_id = ?")
      .bind(store_id)
      .first<{ last_connect_at: number; app_version: string }>();
    expect(row?.last_connect_at).toBeGreaterThan(0);
    expect(row?.app_version).toBe("1.2.3");
    expect(await stubFor(store_id).connection()).toBe("relay_connected");
    sock.ws.close(1000);
  });

  it("is not online before hello, and rejects other types before hello", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    expect(await stubFor(store_id).connection()).toBe("store_offline");
    sock.send(JSON.stringify({ v: 1, id: "x", type: "report.get", payload: {} }));
    expect(JSON.parse(await sock.next()).error.code).toBe("not_ready");
    await sendHello(sock);
    sock.send(JSON.stringify({ v: 1, id: "y", type: "nope", payload: {} }));
    expect(JSON.parse(await sock.next())).toMatchObject({ re: "y", ok: false, error: { code: "unknown_type" } });
    sock.ws.close(1000);
  });

  it("answers the text ping itself and survives eviction (hibernation)", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    await sendHello(sock);
    sock.send("ping");
    expect(await sock.next()).toBe("pong");

    await evictDurableObject(stubFor(store_id)); // object torn down, socket hibernates
    sock.send("ping");
    expect(await sock.next()).toBe("pong");
    expect(await stubFor(store_id).connection()).toBe("relay_connected");
    // a message after hibernation still reaches the object and its stored state
    sock.send(JSON.stringify({ v: 1, id: "z", type: "nope", payload: {} }));
    expect(JSON.parse(await sock.next()).error.code).toBe("unknown_type");
    sock.ws.close(1000);
  });

  it("reports store_offline when pings stop, and recovers when they resume", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    await sendHello(sock);
    const stub = stubFor(store_id);
    expect(await stub.connection()).toBe("relay_connected");

    await sleep(Number(env.OFFLINE_AFTER_MS) + 150); // no ping: a cut network without FIN
    expect(await stub.connection()).toBe("store_offline");
    expect(await stub.request("report.get", {})).toMatchObject({ ok: false, error: { code: "store_offline", status: 503 } });

    sock.send("ping");
    expect(await sock.next()).toBe("pong");
    expect(await stub.connection()).toBe("relay_connected");
    sock.ws.close(1000);
  });

  it("gives 504 to a request inside the window, then drops the half-open socket", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    await sendHello(sock);
    const stub = stubFor(store_id);

    const started = Date.now();
    const result = await stub.request("report.get", { rid: "r1" });
    expect(result).toMatchObject({ ok: false, error: { code: "pos_timeout", status: 504 } });
    expect(Date.now() - started).toBeGreaterThanOrEqual(Number(env.POS_REPLY_TIMEOUT_MS) - 20);
    expect((await sock.closed).code).toBe(CloseCode.PosTimeout);
    expect(await stub.connection()).toBe("store_offline");
    // the retry gets an immediate 503
    expect(await stub.request("report.get", {})).toMatchObject({ ok: false, error: { code: "store_offline" } });
  });

  it("relays a request and its reply", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    await sendHello(sock);
    const pending = stubFor(store_id).request("report.get", { rid: "r2" });
    const req = JSON.parse(await sock.next());
    expect(req).toMatchObject({ v: 1, type: "report.get", payload: { rid: "r2" } });
    sock.send(JSON.stringify({ v: 1, type: "reply", re: req.id, ok: true, payload: { hi: 1 } }));
    expect(await pending).toEqual({ ok: true, payload: { hi: 1 } });
    sock.ws.close(1000);
  });

  it("closes oversized or binary frames", async () => {
    const { credential } = await enroll();
    const big = await connectPos(credential);
    await sendHello(big);
    big.send("x".repeat(1024 * 1024 + 1));
    expect((await big.closed).code).toBe(1009);

    await sleep(Number(env.CONNECT_THROTTLE_MS) + 50);
    const bin = await connectPos(credential);
    bin.ws.send(new Uint8Array([1, 2, 3]));
    expect((await bin.closed).code).toBe(1003);
  });
});

describe("POS socket: one per store, throttle, block", () => {
  it("throttles reconnects and replaces the older socket with 4000", async () => {
    const { store_id, credential } = await enroll();
    const first = await connectPos(credential);
    await sendHello(first);

    const fast = await refused(connectPos(credential));
    expect(fast.status).toBe(429);
    expect(Number(fast.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);

    await sleep(Number(env.CONNECT_THROTTLE_MS) + 50);
    const second = await connectPos(credential);
    expect((await first.closed).code).toBe(CloseCode.Replaced);
    await sendHello(second);
    expect(await stubFor(store_id).connection()).toBe("relay_connected");
    second.ws.close(1000);
  });

  it("admin block closes the socket with 4403, refuses reconnects, and can be undone", async () => {
    const { store_id, credential } = await enroll();
    const sock = await connectPos(credential);
    await sendHello(sock);
    const block = (blocked: boolean, token = env.ADMIN_TOKEN) =>
      call("/v1/admin/block", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ store_id, blocked }),
      });

    expect((await block(true, "wrong")).status).toBe(401);
    expect((await block(true)).status).toBe(200);
    expect((await sock.closed).code).toBe(CloseCode.Blocked);
    expect(await stubFor(store_id).connection()).toBe("store_offline");
    const status = await env.DB.prepare("SELECT status FROM stores WHERE store_id = ?").bind(store_id).first("status");
    expect(status).toBe("blocked");

    await sleep(Number(env.CONNECT_THROTTLE_MS) + 50);
    const refusedRes = await refused(connectPos(credential));
    expect(refusedRes.status).toBe(403);
    expect(((await refusedRes.json()) as any).error.code).toBe("store_blocked");

    expect((await block(false)).status).toBe(200);
    const again = await connectPos(credential);
    await sendHello(again);
    again.ws.close(1000);
  });
});
