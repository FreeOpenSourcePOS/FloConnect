// Fixes from the pairing / abuse security review: per-socket limits, pre-auth limits, undelivered
// approvals, random device tokens, malformed POS replies, late socket closes and body streaming.
import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { parseFrame } from "../shared/protocol.ts";
import { b64u, cat, lp, sha256, utf8 } from "../shared/transcript.ts";
import { call, connectPos, doSql, enroll, expireAttempt, freshIp, HELLO, inDo, inOneMinute, sleep } from "./helpers.ts";
import { Phone, TestPos } from "./ref/harness.ts";

const ident = { device_name: "x", platform: "ios", app_version: "1" };

async function openFrames(pos: TestPos, n: number): Promise<string[]> {
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const q = await pos.crypto.openQr();
    out.push(JSON.stringify({ v: 1, id: `o${i}`, type: "pair.open", payload: { wrapped_key: q.wrappedKey, key_id: q.keyId } }));
  }
  return out;
}

describe("finding 2: per-socket POS limits (memory only)", () => {
  it("accepts hello once per socket; a second hello closes with 4429 and reconnects are refused for a while", async () => {
    const pos = await TestPos.start();
    pos.sock.send(JSON.stringify({ v: 1, id: "h2", type: "hello", payload: HELLO }));
    expect((await pos.sock.closed).code).toBe(4429);
    const refused = await connectPos(pos.credential).catch((r: Response) => r);
    expect((refused as Response).status).toBe(429);
    expect(Number((refused as Response).headers.get("Retry-After"))).toBeGreaterThan(0);
    pos.close();
  });

  it("a pair.open flood is cut off at the burst: few audit rows and D1 rows, then close 4429", async () => {
    const pos = await TestPos.start();
    for (const f of await openFrames(pos, 40)) pos.sock.send(f);
    expect((await pos.sock.closed).code).toBe(4429);
    const audit = await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM audit WHERE kind = 'pair_open'");
    expect(audit[0].n).toBeLessThanOrEqual(20); // the test burst; the default is 3
    expect(audit[0].n).toBeGreaterThan(0);
    expect((await connectPos(pos.credential).catch((r: Response) => r) as Response).status).toBe(429);
    pos.close();
  });

  it("any request flood is cut off at the per-minute budget", async () => {
    const pos = await TestPos.start();
    for (let i = 0; i < 80; i++) pos.sock.send(JSON.stringify({ v: 1, id: `d${i}`, type: "devices.list", payload: {} }));
    expect((await pos.sock.closed).code).toBe(4429);
    pos.close();
  });

  it("unsolicited reply frames count against the per-socket budget (before and after hello)", async () => {
    // Before hello: flooding unsolicited reply frames triggers 4429 and reconnect ban.
    const e1 = await enroll();
    const s1 = await connectPos(e1.credential);
    for (let i = 0; i < 80; i++) {
      s1.send(JSON.stringify({ v: 1, type: "reply", re: `fake-pre-${i}`, ok: true, payload: null }));
    }
    expect((await s1.closed).code).toBe(4429);
    expect(((await connectPos(e1.credential).catch((r: Response) => r)) as Response).status).toBe(429);

    // After hello: flooding unmatched reply frames also triggers 4429 and reconnect ban.
    const pos = await TestPos.start();
    for (let i = 0; i < 80; i++) {
      pos.sock.send(JSON.stringify({ v: 1, type: "reply", re: `fake-post-${i}`, ok: true, payload: null }));
    }
    expect((await pos.sock.closed).code).toBe(4429);
    expect(((await connectPos(pos.credential).catch((r: Response) => r)) as Response).status).toBe(429);
    pos.close();
  });

  it("does not hurt legitimate use: hello after a reconnect, and the owner re-showing the QR", async () => {
    const pos = await TestPos.start();
    for (let i = 0; i < 5; i++) await pos.openPairing(); // owner taps "show QR" again and again
    pos.close();
    await sleep(450); // the 400 ms connect throttle of the tests
    await pos.connect(); // a new socket sends its own hello
    expect((await pos.rpc("devices.list", {})).ok).toBe(true);
    await pos.openPairing();
    expect((await new Phone().summary({ storeId: pos.storeId, token: "x" } as any)).status).toBe(401);
    pos.close();
  });

  it("the pair.open bucket refills one token per interval", async () => {
    const e = await enroll();
    await inDo(e.store_id, async (instance) => {
      let t = 5_000_000;
      const spy = vi.spyOn(Date, "now").mockImplementation(() => t);
      const ws = {}; // the budget is keyed by socket object
      try {
        for (let i = 0; i < 20; i++) expect(instance.overBudget(ws, "pair.open")).toBe(false);
        expect(instance.overBudget(ws, "pair.open")).toBe(true);
        t += 10_000;
        expect(instance.overBudget(ws, "pair.open")).toBe(false);
        expect(instance.overBudget(ws, "pair.open")).toBe(true);
        t += 20 * 10_000 + 60_000;
        for (let i = 0; i < 20; i++) expect(instance.overBudget(ws, "pair.open")).toBe(false);
      } finally {
        spy.mockRestore();
      }
    });
  });
});

function patchPrototype(instance: any, methods: string[], counts: Record<string, number>, restore: Array<() => void>): void {
  const proto = Object.getPrototypeOf(instance);
  for (const m of methods) {
    const orig = proto[m];
    proto[m] = function (this: unknown, ...args: unknown[]) {
      counts[m]! += 1;
      return orig.apply(this, args);
    };
    restore.push(() => {
      proto[m] = orig;
    });
  }
}

/** Counts calls that reach a Durable Object method (the prototype is shared by every instance). */
async function countDoCalls(storeId: string, methods: string[], run: () => Promise<void>): Promise<Record<string, number>> {
  const counts: Record<string, number> = Object.fromEntries(methods.map((m) => [m, 0]));
  const restore: Array<() => void> = [];
  await inDo(storeId, (instance) => patchPrototype(instance, methods, counts, restore));
  try {
    await run();
  } finally {
    restore.forEach((r) => r());
  }
  return counts;
}

/** Runs `n` calls at once (the per-IP window is fixed, so the burst must be quick). */
function burst<T>(n: number, fn: () => Promise<T>): Promise<T[]> {
  return Promise.all(Array.from({ length: n }, fn));
}

describe("finding 3: per-IP limit before any Durable Object call", () => {
  it("stores routes: a well-formed fake token for a real store reaches the DO a bounded number of times", async () => {
    await inOneMinute(async () => {
      const e = await enroll();
      const phone = new Phone(freshIp());
      const fake = `flo_dv_${e.store_id}_${"b".repeat(16)}_${"C".repeat(43)}`;
      let statuses: number[] = [];
      const counts = await countDoCalls(e.store_id, ["summary"], async () => {
        statuses = await burst(150, async () => (await phone.api(`/stores/${e.store_id}/summary`, {}, fake)).status);
      });
      expect(statuses).toContain(401);
      expect(statuses).toContain(429);
      expect(counts.summary).toBeGreaterThan(0);
      expect(counts.summary).toBeLessThanOrEqual(120); // the DO was not called for the rest
    });
  });

  it("POS connect with a wrong secret", async () => {
    await inOneMinute(async () => {
      const e = await enroll();
      const wrong = `flo_cn_${e.store_id}_${"A".repeat(43)}`;
      const ip = freshIp();
      let statuses: number[] = [];
      const counts = await countDoCalls(e.store_id, ["fetch"], async () => {
        statuses = await burst(150, async () => (await call("/v1/pos/connect?proto=1", { ip, headers: { Upgrade: "websocket", Authorization: `Bearer ${wrong}` } })).status);
      });
      expect(statuses).toContain(429);
      expect(counts.fetch).toBeLessThanOrEqual(120);
    });
  });

  it("redeem, reveal and finish: every request is either answered 429 at the Worker or reaches the DO, and at most 120 do", async () => {
    // One store per route, run side by side: each DO call here costs a storage write.
    const one = async (route: "redeem" | "reveal" | "finish") => {
      const e = await enroll();
      const attempt = { attempt_id: e.store_id + "0".repeat(16), attempt_secret: "A".repeat(43) };
      const body =
        route === "redeem"
          ? { store_id: e.store_id, p: "A".repeat(22), ...ident }
          : route === "reveal"
            ? { ...attempt, pka: "B" + "A".repeat(86), na: "A".repeat(22) }
            : attempt;
      await inOneMinute(async () => {
        const phone = new Phone(freshIp());
        let statuses: number[] = [];
        const counts = await countDoCalls(e.store_id, [route], async () => {
          statuses = await burst(140, async () => (await phone.post(`/pairing/${route}`, body)).status);
        });
        const limited = statuses.filter((s) => s === 429).length;
        expect(counts[route], route).toBeLessThanOrEqual(120);
        expect(limited + counts[route]!, route).toBe(140);
        expect(limited, route).toBeGreaterThanOrEqual(20);
      });
    };
    await Promise.all([one("redeem"), one("reveal"), one("finish")]);
  }, 60_000);
});

describe("finding 4: an approved but undelivered device", () => {
  async function approvedUndelivered() {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const a = new Phone();
    const m = await a.startManual(code);
    await pos.waitSas();
    expect((await pos.decide(true)).ok).toBe(true);
    return { pos, a, m };
  }

  it("a second claim cannot replace it while it waits; the first phone still collects", async () => {
    const { pos, a, m } = await approvedUndelivered();
    const second = await pos.openPairing();
    const b = new Phone();
    const res = await b.post("/pairing/claim", { code: second.code, ...b.ident() });
    expect(res.status).toBe(404);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 1 }]);
    const paired = await m.finish();
    expect((await a.summary(paired)).status).toBe(200);
    // Delivered: now the second phone may claim.
    expect((await b.post("/pairing/claim", { code: second.code, ...b.ident() })).status).toBe(200);
    pos.close();
  });

  it("past its deadline the device row is deleted, not left alive, and the slot is free", async () => {
    const { pos, m } = await approvedUndelivered();
    const second = await pos.openPairing();
    await expireAttempt(pos.storeId);
    const b = new Phone();
    expect((await b.post("/pairing/claim", { code: second.code, ...b.ident() })).status).toBe(200);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    expect((await m.finishOnce()).status).toBe(404);
    pos.close();
  });
});

describe("finding 5: the manual-route token is random and minted at delivery", () => {
  it("is unrelated to attempt_secret, absent before delivery, unusable before it, and delivered once", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const phone = new Phone();
    const m = await phone.startManual(code);
    await pos.waitSas();
    await pos.decide(true);

    // Approved, not delivered: the device row has no hash a secret could match.
    const before = (await doSql(pos.storeId, "SELECT token_hash FROM devices"))[0].token_hash as string;
    expect(before).not.toMatch(/^[0-9a-f]{64}$/);

    // Two finishes race: exactly one gets the bundle.
    const [x, y] = await Promise.all([m.finishOnce(), m.finishOnce()]);
    expect([x.status, y.status].sort()).toEqual([200, 404]);
    const bundle: any = await (x.status === 200 ? x : y).json();
    const [, , storeId, deviceId, ...rest] = bundle.device_token.split("_");
    const secret = rest.join("_"); // base64url can contain "_"

    // The old derivation from attempt_secret no longer gives the secret.
    const old = b64u(await sha256(cat(utf8("fc-token"), lp(m.claim.attempt_secret), lp(deviceId))));
    expect(secret).not.toBe(old);
    expect((await phone.api(`/stores/${storeId}/summary`, {}, `flo_dv_${storeId}_${deviceId}_${old}`)).status).toBe(401);

    // The real token works, and the stored hash is exactly its hash.
    expect((await phone.api(`/stores/${storeId}/summary`, {}, bundle.device_token)).status).toBe(200);
    const after = (await doSql(pos.storeId, "SELECT token_hash FROM devices"))[0].token_hash;
    expect(after).toBe(createHash("sha256").update(secret).digest("hex"));
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    pos.close();
  });

  it("two pairings of the same shape never share a secret", async () => {
    const pos = await TestPos.start();
    const secrets: string[] = [];
    for (let i = 0; i < 2; i++) {
      const { code } = await pos.openPairing();
      const m = await new Phone().startManual(code);
      await pos.waitSas();
      await pos.decide(true);
      const p = await m.finish();
      secrets.push(p.token.split("_").slice(4).join("_"));
    }
    expect(secrets[0]).not.toBe(secrets[1]);
    pos.close();
  });
});

describe("finding 6: a failed POS reply without an error object", () => {
  it("parseFrame fills in a bad_reply error", () => {
    for (const bad of ['{"v":1,"type":"reply","re":"r","ok":false}', '{"v":1,"type":"reply","re":"r","ok":false,"error":null}', '{"v":1,"type":"reply","re":"r","ok":false,"error":"x"}']) {
      const f = parseFrame(bad);
      expect(f?.kind === "reply" && !f.reply.ok && f.reply.error).toMatchObject({ code: "bad_reply", status: 502 });
    }
  });

  it("a report gets 502, not 500", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const phone = new Phone();
    const paired = await phone.pairByQr(qr);
    pos.override = (m) => (m.type === "report.get" ? { v: 1, type: "reply", re: m.id, ok: false } : undefined);
    const { res } = await phone.report(paired, { view: "sales" });
    expect(res.status).toBe(502);
    expect(((await res.json()) as any).error.code).toBe("bad_reply");
    pos.close();
  });

  it("a report with a non-primitive error.message returns a clean fallback error, not 500", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const phone = new Phone();
    const paired = await phone.pairByQr(qr);

    pos.override = (m) =>
      m.type === "report.get"
        ? { v: 1, type: "reply", re: m.id, ok: false, error: { code: "bad_query", status: 400, message: { toString: null } } }
        : undefined;
    const crash = await phone.report(paired, { view: "sales" });
    expect(crash.res.status).toBe(400);
    expect(await crash.res.json()).toEqual({
      error: { code: "bad_query", message: "The POS reported an error" },
      message: "The POS reported an error",
    });

    pos.override = (m) =>
      m.type === "report.get"
        ? { v: 1, type: "reply", re: m.id, ok: false, error: { code: "bad_query", status: 400, message: {} } }
        : undefined;
    const obj = await phone.report(paired, { view: "sales" });
    expect(obj.res.status).toBe(400);
    expect(((await obj.res.json()) as any).error.message).toBe("The POS reported an error");
    pos.close();
  });

  it("a pair.claim answered that way ends the attempt and is not a 500", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    pos.override = (m) => (m.type === "pair.claim" ? { v: 1, type: "reply", re: m.id, ok: false } : undefined);
    const res = await new Phone().post("/pairing/claim", { code, ...ident });
    expect(res.status).toBe(404);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    pos.close();
  });
});

describe("finding 7: a replaced socket's late close", () => {
  it("does not end the attempt that belongs to the live socket", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);
    expect(m.sas).toMatch(/^\d{6}$/);
    await inDo(pos.storeId, async (instance) => {
      const ws = (instance.ctx.getWebSockets() as WebSocket[]).find((w) => {
        const s = w.deserializeAttachment() as { hello: boolean; dead: boolean } | null;
        return s?.hello && !s.dead;
      })!;
      expect(ws).toBeTruthy();
      // The server already replaced this socket (it is marked dead); its close arrives only now.
      ws.serializeAttachment({ ...(ws.deserializeAttachment() as object), dead: true });
      await instance.webSocketClose(ws, 1000);
      await instance.webSocketError(ws);
    });
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 1 }]);
    pos.close();
  });

  it("a live socket that closes still ends it", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    await new Phone().startManual(code);
    pos.close();
    await sleep(100);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
  });
});

describe("finding 8: bodies are read as a stream and cut at 4 KiB", () => {
  function chunked(chunks: number): { body: ReadableStream<Uint8Array>; pulled: () => number } {
    let n = 0;
    const chunk = new Uint8Array(1024).fill(0x41);
    const body = new ReadableStream<Uint8Array>({
      pull(c) {
        if (n >= chunks) return c.close();
        n++;
        c.enqueue(chunk);
      },
    });
    return { body, pulled: () => n };
  }

  it("a chunked upload with no Content-Length is refused without reading it all", async () => {
    const s = chunked(4000); // about 4 MB if read in full
    const res = await call("/api/pairing/claim", {
      method: "POST",
      body: s.body,
      duplex: "half",
      headers: { "X-Flo-Proto": "1", "Content-Type": "application/json" },
    } as RequestInit);
    expect(res.status).toBe(413);
    expect(s.pulled()).toBeLessThan(100);
  });

  it("the same for enrolment", async () => {
    const s = chunked(4000);
    const res = await call("/v1/enroll", {
      method: "POST",
      body: s.body,
      duplex: "half",
      headers: { "Content-Type": "application/json" },
    } as RequestInit);
    expect(res.status).toBe(413);
    expect(s.pulled()).toBeLessThan(100);
  });

  it("a small streamed body still works", async () => {
    const text = JSON.stringify({ code: "7K3M9Q2X", ...ident });
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(utf8(text));
        c.close();
      },
    });
    const res = await call("/api/pairing/claim", { method: "POST", body, duplex: "half", headers: { "X-Flo-Proto": "1" } } as RequestInit);
    expect(res.status).toBe(404); // read and parsed: the code is simply unknown
  });
});
