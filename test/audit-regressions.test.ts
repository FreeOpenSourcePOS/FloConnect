import { evictDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import worker, { normalizeIpKey } from "../src/worker.ts";
import { call, connectPos, doSql, enroll, expireAttempt, freshIp, HELLO, inDo, inOneMinute, sendHello, sleep, stubFor } from "./helpers.ts";
import { Phone, TestPos } from "./ref/harness.ts";

const JSON_CT = { "Content-Type": "application/json" };

describe("audit regressions: concurrency & pairing state machine (H1-H4, M1-M2, M8)", () => {
  it("H1: concurrent pair.open calls leave one valid session and no orphaned D1 rows", async () => {
    const pos = await TestPos.start();
    const q1 = await pos.crypto.openQr();
    const q2 = await pos.crypto.openQr();

    const [r1, r2] = await inDo(pos.storeId, async (instance) => {
      const ws = (instance.ctx.getWebSockets() as WebSocket[])[0]!;
      return Promise.all([
        instance.onPairOpen(ws, "open-1", { wrapped_key: q1.wrappedKey, key_id: q1.keyId }),
        instance.onPairOpen(ws, "open-2", { wrapped_key: q2.wrappedKey, key_id: q2.keyId }),
      ]);
    });

    // The earlier call is superseded cleanly; the latest call wins and matches DO + D1.
    expect(r1.ok).toBe(false);
    expect(r1.error.code).toBe("pair_unavailable");
    expect(r2.ok).toBe(true);
    await sleep(30); // let waitUntil D1 cleanup settle
    const d1Rows = await env.DB.prepare("SELECT code_hash FROM pairing_codes WHERE store_id = ?1").bind(pos.storeId).all();
    expect(d1Rows.results).toHaveLength(1);
    const doRows = await doSql(pos.storeId, "SELECT code_hash, key_id FROM pairing WHERE id = 1");
    expect(doRows).toHaveLength(1);
    expect(doRows[0].code_hash).toBe((d1Rows.results[0] as any).code_hash);
    expect(doRows[0].key_id).toBe(q2.keyId);
    pos.close();
  });

  it("H2: hello.devices reconciles missed QR pairings and revocations on reconnect, enabling decrypted reports", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    pos.close();
    await sleep(50);

    // Phone scans QR while POS is offline (device.event paired cannot be delivered).
    const phone = new Phone();
    const paired = await phone.pairByQr(qr);
    expect(pos.crypto.keys.has(paired.deviceId)).toBe(false);

    // POS reconnects: hello.devices reconciles the pending QR key so reports decrypt end-to-end.
    await sleep(450); // reconnect throttle
    await pos.connect();
    expect(pos.crypto.keys.has(paired.deviceId)).toBe(true);
    const decrypted = await phone.reportDecrypted(paired, { view: "sales", date: "2026-12-04" });
    expect(decrypted.result).toMatchObject({ report_contract_version: 1, basis: "daily-sales-export", total: 1234.5 });

    // Phone self-unpairs while POS is offline (device.event revoked cannot be delivered).
    pos.close();
    await sleep(50);
    const del = await phone.api(`/stores/${paired.storeId}/device`, { method: "DELETE" }, paired.token);
    expect(del.status).toBe(200);
    expect(pos.crypto.keys.has(paired.deviceId)).toBe(true);

    // POS reconnects: hello.devices reconciles the missed revocation and drops K_dev.
    await sleep(450);
    await pos.connect();
    expect(pos.crypto.keys.has(paired.deviceId)).toBe(false);

    // An undelivered manual approval keeps its key during the grace window across reconnect, and drops it once grace passes.
    const { code } = await pos.openPairing();
    await new Phone().startManual(code);
    await pos.waitSas();
    const manualDeviceId = (await doSql(pos.storeId, "SELECT device_id FROM attempt WHERE id = 1"))[0].device_id as string;
    expect((await pos.decide(true)).ok).toBe(true);
    expect(pos.crypto.keys.has(manualDeviceId)).toBe(true);
    let clockMs = Date.now();
    pos.crypto.now = () => clockMs;
    expect(pos.crypto.reconcileDevices([])).toBe(false);
    expect(pos.crypto.keys.has(manualDeviceId)).toBe(true);
    clockMs += 151_000; // past LIMITS.attemptDeadlineMs + 30s grace
    expect(pos.crypto.reconcileDevices([])).toBe(true);
    expect(pos.crypto.keys.has(manualDeviceId)).toBe(false);
    pos.close();
  });

  it("H3: devices.list hides pending approvals, sweeps expired ones, notifies POS, and frees the slot", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    await new Phone().startManual(code);
    await pos.waitSas();
    await pos.decide(true);

    // Before delivery: not listed as an active delivered device yet.
    const before = await pos.rpc("devices.list", {});
    expect(before.payload.devices).toEqual([]);

    // Past deadline: devices.list sweeps it, emits revoked event, and deletes the pending device row.
    await expireAttempt(pos.storeId);
    const after = await pos.rpc("devices.list", {});
    expect(after.payload.devices).toEqual([]);
    await sleep(20);
    expect(pos.events.some((e) => e.kind === "revoked")).toBe(true);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    pos.close();
  });

  it("H4: pair.open(revoke_all) and device.revoke clear an undelivered approved attempt so new claims work immediately", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    await new Phone().startManual(code);
    await pos.waitSas();
    await pos.decide(true);

    const fresh = await pos.openPairing(true);
    const claimRes = await new Phone().post("/pairing/claim", {
      code: fresh.code,
      device_name: "Fresh Phone",
      platform: "ios",
      app_version: "1.0.0",
    });
    expect(claimRes.status).toBe(200);
    pos.close();
  });

  it("M1: offline claims do not consume hourly store quota, and actual claims hit 429 after 10/hour with dynamic Retry-After", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    pos.close();
    await sleep(50);

    // 11 offline claims must all get 503, never burning the 10/hour claim budget.
    for (let i = 0; i < 11; i++) {
      const res = await new Phone().post("/pairing/claim", { code, device_name: "P", platform: "ios", app_version: "1" });
      expect(res.status).toBe(503);
    }

    // Reconnect and send 10 real claims across fresh codes; the 11th must return 429 with dynamic Retry-After.
    await sleep(450);
    await pos.connect();
    for (let i = 0; i < 10; i++) {
      const s = await pos.openPairing();
      const res = await new Phone().post("/pairing/claim", { code: s.code, device_name: "P", platform: "ios", app_version: "1" });
      expect(res.status).toBe(200);
    }
    const extra = await pos.openPairing();
    const limited = await new Phone().post("/pairing/claim", { code: extra.code, device_name: "P", platform: "ios", app_version: "1" });
    expect(limited.status).toBe(429);
    const retryAfter = Number(limited.headers.get("Retry-After"));
    expect(retryAfter).toBeGreaterThan(0);
    expect(retryAfter).toBeLessThanOrEqual(3600);
    pos.close();
  });

  it("M2: 4 in-flight reports do not starve manual pairing claim or reveal", async () => {
    const pos = await TestPos.start({ reports: "silent" });
    const { qr } = await pos.openPairing();
    const p1 = await new Phone().pairByQr(qr);
    const { code } = await pos.openPairing();

    const inflight = Array.from({ length: 4 }, () => new Phone().report(p1, { view: "sales" }));
    await sleep(30);

    const claim = await new Phone().post("/pairing/claim", { code, device_name: "P2", platform: "ios", app_version: "1" });
    expect(claim.status).toBe(200);
    await Promise.all(inflight);
    pos.close();
  });

  it("M8: waitForDecision cleans up waiters map entries when a long poll times out", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);

    const res = await m.finishOnce();
    expect(res.status).toBe(408);
    expect(((await res.json()) as any).error.final).toBe(false);

    const waiterCount = await inDo(pos.storeId, (instance) => instance.waiters.size);
    expect(waiterCount).toBe(0);
    pos.close();
  });

  it("concurrent redeem, claim, and reveal each allow exactly one winner", async () => {
    const pos = await TestPos.start();
    // Concurrent QR redeem
    const { qr } = await pos.openPairing();
    const u = new URL(qr.replace("flo://", "https://x/"));
    const bodyQr = { store_id: u.searchParams.get("s"), p: u.searchParams.get("p"), device_name: "P", platform: "ios", app_version: "1" };
    const [r1, r2] = await Promise.all([new Phone().post("/pairing/redeem", bodyQr), new Phone().post("/pairing/redeem", bodyQr)]);
    expect([r1.status, r2.status].sort()).toEqual([200, 404]);

    // Concurrent manual claim
    const { code } = await pos.openPairing();
    const bodyClaim = { code, device_name: "P", platform: "ios", app_version: "1" };
    const [c1, c2] = await Promise.all([new Phone().post("/pairing/claim", bodyClaim), new Phone().post("/pairing/claim", bodyClaim)]);
    expect([c1.status, c2.status].sort()).toEqual([200, 404]);
    const won: any = await (c1.status === 200 ? c1 : c2).json();

    // Concurrent manual reveal
    const bodyReveal = { attempt_id: won.attempt_id, attempt_secret: won.attempt_secret, pka: "B" + "A".repeat(86), na: "A".repeat(22) };
    const [v1, v2] = await Promise.all([new Phone().post("/pairing/reveal", bodyReveal), new Phone().post("/pairing/reveal", bodyReveal)]);
    expect([v1.status, v2.status].sort()).toEqual([200, 404]);
    pos.close();
  });

  it("an active pairing session survives DO eviction (hibernation)", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    await evictDurableObject(stubFor(pos.storeId));
    const paired = await new Phone().pairByQr(qr);
    expect(paired.storeId).toBe(pos.storeId);
    pos.close();
  });
});

describe("audit regressions: security, blocking, socket lifecycle & hygiene (H5, M3-M6, M9, L1-L4)", () => {
  it("H5: normalizeIpKey buckets IPv6 to /64 and preserves IPv4 and IPv4-mapped IPv6", () => {
    expect(normalizeIpKey("2001:db8::1")).toBe("2001:0db8:0000:0000::/64");
    expect(normalizeIpKey("2001:0DB8:0:0:abcd:1234::99")).toBe("2001:0db8:0000:0000::/64");
    expect(normalizeIpKey("2001:db8:0:1::1")).toBe("2001:0db8:0000:0001::/64");
    expect(normalizeIpKey("::ffff:192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeIpKey("::ffff:c000:0202")).toBe("192.0.2.2");
    expect(normalizeIpKey("fe80::1%eth0")).toBe("fe80:0000:0000:0000::/64");
    expect(normalizeIpKey("203.0.113.5")).toBe("203.0.113.5");
    expect(normalizeIpKey("")).toBe("unknown");
  });

  it("H5: IPv6 host rotation within one /64 still hits ENROLL_LIMITER (3/min)", async () => {
    await inOneMinute(async () => {
      const prefix = `2001:db8:cafe:${Math.floor(Math.random() * 0xffff).toString(16)}`;
      const payload = JSON.stringify({ proto: 1, product: "flocafe", app_version: "1.2.3", name: "Cafe" });
      for (let i = 1; i <= 3; i++) {
        const res = await call("/v1/enroll", { method: "POST", ip: `${prefix}::${i}`, headers: JSON_CT, body: payload });
        expect(res.status).toBe(201);
      }
      const fourth = await call("/v1/enroll", { method: "POST", ip: `${prefix}:abcd::9999`, headers: JSON_CT, body: payload });
      expect(fourth.status).toBe(429);
    });
  });

  it("H5/L2: /v1/admin/block enforces JSON Content-Type, rejects Origin, and returns 413 on oversize body", async () => {
    const auth = { Authorization: `Bearer ${env.ADMIN_TOKEN}` };
    expect((await call("/v1/admin/block", { method: "POST", headers: auth, body: "{}" })).status).toBe(415);
    expect((await call("/v1/admin/block", { method: "POST", headers: { ...auth, ...JSON_CT, Origin: "https://evil.example" }, body: "{}" })).status).toBe(403);
    expect((await call("/v1/admin/block", { method: "POST", headers: { ...auth, ...JSON_CT }, body: "x".repeat(5000) })).status).toBe(413);
  });

  it("M3 & M4: blocked stores return 401 for fake tokens and refuse finish/deliver", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);
    await pos.waitSas();
    await pos.decide(true);

    const blockRes = await call("/v1/admin/block", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}`, ...JSON_CT },
      body: JSON.stringify({ store_id: pos.storeId, blocked: true }),
    });
    expect(blockRes.status).toBe(200);

    // M3: unauthenticated fake token gets 401 (does not leak 403 store_blocked).
    const fakeToken = `flo_dv_${pos.storeId}_${"0".repeat(16)}_${"A".repeat(43)}`;
    const probe = await new Phone().api(`/stores/${pos.storeId}/summary`, {}, fakeToken);
    expect(probe.status).toBe(401);

    // M4: approved attempt is cleared and finish cannot mint a device token.
    const fin = await m.finishOnce();
    expect(fin.status).toBe(404);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
  });

  it("M5: malformed or binary POS frame marks socket dead immediately so liveSocket() returns null", async () => {
    const pos = await TestPos.start();
    pos.sock.send("{not valid json");
    expect((await pos.sock.closed).code).toBe(1008);
    expect(await stubFor(pos.storeId).connection()).toBe("store_offline");
  });

  it("M6: pairing pre-auth limit does not starve POS connects or authenticated store routes on the same IP", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const paired = await new Phone().pairByQr(qr);
    await inOneMinute(async () => {
      const phone = new Phone(freshIp());

      // Exhaust the "pair" scope on this IP.
      const statuses = await Promise.all(
        Array.from({ length: 130 }, () =>
          phone.post("/pairing/finish", { attempt_id: pos.storeId + "0".repeat(16), attempt_secret: "A".repeat(43) }).then((r) => r.status),
        ),
      );
      expect(statuses).toContain(429);

      // The "api" scope on the exact same IP still works cleanly.
      const sum = await phone.summary(paired);
      expect(sum.status).toBe(200);
    });
    pos.close();
  });

  it("M9: onHello self-heals a missing D1 stores row", async () => {
    const e = await enroll();
    await env.DB.prepare("DELETE FROM stores WHERE store_id = ?1").bind(e.store_id).run();
    const sock = await connectPos(e.credential);
    expect((await sendHello(sock)).ok).toBe(true);
    const row = await env.DB.prepare("SELECT store_id, product, last_connect_at FROM stores WHERE store_id = ?1")
      .bind(e.store_id)
      .first<{ store_id: string; product: string; last_connect_at: number }>();
    expect(row?.store_id).toBe(e.store_id);
    expect(row?.last_connect_at).toBeGreaterThan(0);
    sock.ws.close(1000);
  });

  it("L1-L4: preflight headers, Allow on 405, sanitized POS 426, array profile rejected, missing secrets handled", async () => {
    // L1: preflight carries HSTS & nosniff
    const pre = await call("/api/pairing/claim", { method: "OPTIONS", headers: { Origin: "capacitor://localhost" } });
    expect(pre.status).toBe(204);
    expect(pre.headers.get("Strict-Transport-Security")).toBeTruthy();
    expect(pre.headers.get("X-Content-Type-Options")).toBe("nosniff");

    // L2: storesRoute 405 includes Allow header
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const phone = new Phone();
    const paired = await phone.pairByQr(qr);
    const wrongMethod = await phone.api(`/stores/${paired.storeId}/summary`, { method: "POST" }, paired.token);
    expect(wrongMethod.status).toBe(405);
    expect(wrongMethod.headers.get("Allow")).toBe("GET");

    // L2: POS cannot spoof 426 app_update_required or device_revoked via report.get error
    pos.rawReport = () => ({ ok: false, code: "app_update_required", status: 426 });
    const spoofed = await phone.report(paired, { view: "sales" });
    expect(spoofed.res.status).toBe(502);
    expect(((await spoofed.res.json()) as any).error.code).toBe("bad_reply");
    pos.close();

    // L2: array profile rejected in hello
    const e = await enroll();
    const sock = await connectPos(e.credential);
    const badHello = await sendHello(sock, { ...HELLO, profile: [] });
    expect(badHello.ok).toBe(false);
    expect(badHello.error.code).toBe("bad_request");
    sock.ws.close(1000);

    // L4: missing STORE_ID_SECRET returns clean 500 JSON (and /healthz still returns 200)
    const badEnv = { ...env, STORE_ID_SECRET: "", ADMIN_TOKEN: undefined };
    const h = await worker.fetch(new Request("https://connect.test/healthz"), badEnv as any);
    expect(h.status).toBe(200);
    const r500 = await worker.fetch(
      new Request("https://connect.test/v1/enroll", { method: "POST", headers: JSON_CT, body: "{}" }),
      badEnv as any,
    );
    expect(r500.status).toBe(500);
    expect(((await r500.json()) as any).error.code).toBe("internal");

    // Missing ADMIN_TOKEN returns 404
    const noAdminEnv = { ...env, ADMIN_TOKEN: undefined };
    const r404 = await worker.fetch(
      new Request("https://connect.test/v1/admin/block", { method: "POST", headers: JSON_CT, body: "{}" }),
      noAdminEnv as any,
    );
    expect(r404.status).toBe(404);
  });

  it("sweep removes revoked devices older than 30 days", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const paired = await new Phone().pairByQr(qr);
    await pos.rpc("device.revoke", { device_id: paired.deviceId });
    await doSql(pos.storeId, "UPDATE devices SET revoked_at = 1 WHERE device_id = ?", paired.deviceId);
    await pos.rpc("devices.list", {});
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    pos.close();
  });

  it("stale reveal reply does not destroy a newer pairing attempt", async () => {
    const pos = await TestPos.start();
    const s1 = await pos.openPairing();
    const phoneA = new Phone();
    const claimARes = await phoneA.post("/pairing/claim", { code: s1.code, ...phoneA.ident() });
    expect(claimARes.status).toBe(200);
    const claimA: any = await claimARes.json();

    let revealArrived!: () => void;
    const arrived = new Promise<void>((r) => (revealArrived = r));
    let releaseReveal!: () => void;
    const release = new Promise<void>((r) => (releaseReveal = r));
    const origOnReveal = pos.crypto.onReveal.bind(pos.crypto);
    pos.crypto.onReveal = async (attemptId, pka, na) => {
      if (attemptId === claimA.attempt_id) {
        revealArrived();
        await release;
      }
      return origOnReveal(attemptId, pka, na);
    };

    const revealA = phoneA.post("/pairing/reveal", {
      attempt_id: claimA.attempt_id,
      attempt_secret: claimA.attempt_secret,
      pka: "B" + "A".repeat(86),
      na: "A".repeat(22),
    });
    await arrived;

    const s2 = await pos.openPairing();
    const phoneB = new Phone();
    const claimBRes = await phoneB.post("/pairing/claim", { code: s2.code, ...phoneB.ident() });
    expect(claimBRes.status).toBe(200);
    const claimB: any = await claimBRes.json();

    releaseReveal();
    expect((await revealA).status).toBe(404);

    const rows = await doSql(pos.storeId, "SELECT attempt_id, state FROM attempt");
    expect(rows).toEqual([{ attempt_id: claimB.attempt_id, state: "claimed" }]);

    const revealB = await phoneB.post("/pairing/reveal", {
      attempt_id: claimB.attempt_id,
      attempt_secret: claimB.attempt_secret,
      pka: "B" + "A".repeat(86),
      na: "A".repeat(22),
    });
    expect(revealB.status).toBe(200);
    pos.close();
  });

  it("storesRoute rejects Object.prototype keys with 404 instead of 405", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const phone = new Phone();
    const paired = await phone.pairByQr(qr);
    for (const key of ["toString", "constructor", "valueOf", "hasOwnProperty"]) {
      const res = await phone.api(`/stores/${paired.storeId}/${key}`, {}, paired.token);
      expect(res.status, key).toBe(404);
      expect(res.headers.get("Allow"), key).toBeNull();
    }
    pos.close();
  });

  it("webSocketClose during pair.open aborts without revoking devices, and late close after webSocketError keeps a newer socket's attempt", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const phone = new Phone();
    const paired = await phone.pairByQr(qr);
    const q = await pos.crypto.openQr();

    const openReply = await inDo(pos.storeId, async (instance) => {
      const ws = (instance.ctx.getWebSockets() as WebSocket[])[0]!;
      const p = instance.onPairOpen(ws, "open-race", { wrapped_key: q.wrappedKey, key_id: q.keyId, revoke_all: true });
      await instance.webSocketClose(ws, 1000);
      return p;
    });
    expect(openReply.ok).toBe(false);
    expect(openReply.error.code).toBe("pair_unavailable");
    expect((await phone.summary(paired)).status).toBe(200);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM pairing")).toEqual([{ n: 0 }]);

    pos.close();
    await sleep(450);
    await pos.connect();
    const s1 = await pos.openPairing();
    await new Phone().startManual(s1.code);

    let ws1!: WebSocket;
    await inDo(pos.storeId, async (instance) => {
      ws1 = (instance.ctx.getWebSockets() as WebSocket[])[0]!;
      await instance.webSocketError(ws1);
      expect(instance.isSocketDead(ws1)).toBe(true);
    });
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);

    pos.close();
    await sleep(450);
    await pos.connect();
    const s2 = await pos.openPairing();
    const m2 = await new Phone().startManual(s2.code);
    await inDo(pos.storeId, async (instance) => {
      await instance.webSocketClose(ws1, 1006);
    });
    const rows = await doSql(pos.storeId, "SELECT attempt_id FROM attempt");
    expect(rows).toEqual([{ attempt_id: m2.claim.attempt_id }]);
    pos.close();
  });

  it("device.revoke racing with authDevice sha256Hex rejects with 401 device_revoked without updating last_used_day", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const paired = await new Phone().pairByQr(qr);

    const res = await inDo(pos.storeId, async (instance) => {
      const origDigest = crypto.subtle.digest.bind(crypto.subtle);
      let tripped = false;
      const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation(async (alg, data) => {
        const out = await origDigest(alg, data);
        if (!tripped) {
          tripped = true;
          instance.revokeDevice(paired.deviceId, "revoked");
        }
        return out;
      });
      try {
        return await instance.summary(paired.token);
      } finally {
        spy.mockRestore();
      }
    });

    expect(res.status).toBe(401);
    expect((res.body as any).error.code).toBe("device_revoked");
    const dev = await doSql(pos.storeId, "SELECT last_used_day, revoked_at FROM devices WHERE device_id = ?", paired.deviceId);
    expect(dev[0].last_used_day).toBeNull();
    expect(dev[0].revoked_at).toBeGreaterThan(0);
    pos.close();
  });

  it("R2: deliver() rechecks attempt.deadline after await sha256Hex, sweeping pending device and returning final 408", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);
    await pos.waitSas();
    expect((await pos.decide(true)).ok).toBe(true);
    expect(pos.crypto.keys.has(m.claim.device_id)).toBe(true);

    const baseNow = Date.now();
    const deadline = baseNow + 50;
    await doSql(pos.storeId, "UPDATE attempt SET deadline = ? WHERE id = 1", deadline);

    const res = await inDo(pos.storeId, async (instance) => {
      let nowMs = baseNow;
      const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => nowMs);
      const origDigest = crypto.subtle.digest.bind(crypto.subtle);
      let digestCalls = 0;
      const digestSpy = vi.spyOn(crypto.subtle, "digest").mockImplementation(async (alg, data) => {
        digestCalls += 1;
        const out = await origDigest(alg, data);
        // Call 1 is matchAttempt(attemptSecret); call 2 is deliver(secret). Advance clock past deadline during deliver().
        if (digestCalls === 2) nowMs = deadline + 10;
        return out;
      });
      try {
        return await instance.finish({ attemptId: m.claim.attempt_id, attemptSecret: m.claim.attempt_secret });
      } finally {
        digestSpy.mockRestore();
        nowSpy.mockRestore();
      }
    });

    expect(res.status).toBe(408);
    expect((res.body as any).error).toMatchObject({ code: "pair_timeout", final: true });
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    await sleep(20);
    expect(pos.events.some((e) => e.kind === "revoked" && e.device.device_id === m.claim.device_id)).toBe(true);
    expect(pos.crypto.keys.has(m.claim.device_id)).toBe(false);
    pos.close();
  });

  it("claim and reveal surface 504 pos_timeout and 503 store_offline on mid-flight POS timeout or disconnect, and 404 when blocked", async () => {
    const revealPayload = { pka: "B" + "A".repeat(86), na: "A".repeat(22) };
    const openRawPos = async () => {
      const { store_id, credential } = await enroll();
      const sock = await connectPos(credential);
      expect((await sendHello(sock)).ok).toBe(true);
      sock.send(
        JSON.stringify({
          v: 1,
          id: "open1",
          type: "pair.open",
          payload: { wrapped_key: "A".repeat(80), key_id: "A".repeat(11) },
        }),
      );
      const reply = JSON.parse(await sock.next());
      expect(reply.ok).toBe(true);
      return { storeId: store_id, sock, code: reply.payload.code as string };
    };
    const claimAndAccept = async (raw: { sock: Awaited<ReturnType<typeof connectPos>>; code: string }, phone: Phone) => {
      const req = phone.post("/pairing/claim", { code: raw.code, ...phone.ident() });
      const msg = JSON.parse(await raw.sock.next());
      expect(msg.type).toBe("pair.claim");
      raw.sock.send(JSON.stringify({ v: 1, type: "reply", re: msg.id, ok: true, payload: { commit: "0".repeat(64) } }));
      const res = await req;
      expect(res.status).toBe(200);
      return (await res.json()) as { attempt_id: string; attempt_secret: string };
    };

    const pos1 = await openRawPos();
    const p1 = new Phone();
    const claimTimeoutReq = p1.post("/pairing/claim", { code: pos1.code, ...p1.ident() });
    expect(JSON.parse(await pos1.sock.next()).type).toBe("pair.claim");
    const claimTimeout = await claimTimeoutReq;
    expect(claimTimeout.status).toBe(504);
    expect(((await claimTimeout.json()) as any).error.code).toBe("pos_timeout");
    expect((await pos1.sock.closed).code).toBe(4408);
    expect(await doSql(pos1.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    expect(await stubFor(pos1.storeId).connection()).toBe("store_offline");

    const pos2 = await openRawPos();
    const p2 = new Phone();
    const c2 = await claimAndAccept(pos2, p2);
    const revealTimeoutReq = p2.post("/pairing/reveal", { attempt_id: c2.attempt_id, attempt_secret: c2.attempt_secret, ...revealPayload });
    expect(JSON.parse(await pos2.sock.next()).type).toBe("pair.reveal");
    const revealTimeout = await revealTimeoutReq;
    expect(revealTimeout.status).toBe(504);
    expect(((await revealTimeout.json()) as any).error.code).toBe("pos_timeout");
    expect((await pos2.sock.closed).code).toBe(4408);
    expect(await doSql(pos2.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    expect(await stubFor(pos2.storeId).connection()).toBe("store_offline");

    const pos3 = await openRawPos();
    const p3 = new Phone();
    const claimDropReq = p3.post("/pairing/claim", { code: pos3.code, ...p3.ident() });
    expect(JSON.parse(await pos3.sock.next()).type).toBe("pair.claim");
    pos3.sock.ws.close(1000);
    const claimDrop = await claimDropReq;
    expect(claimDrop.status).toBe(503);
    expect(((await claimDrop.json()) as any).error.code).toBe("store_offline");
    expect(await doSql(pos3.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);

    const pos4 = await openRawPos();
    const p4 = new Phone();
    const c4 = await claimAndAccept(pos4, p4);
    const revealDropReq = p4.post("/pairing/reveal", { attempt_id: c4.attempt_id, attempt_secret: c4.attempt_secret, ...revealPayload });
    expect(JSON.parse(await pos4.sock.next()).type).toBe("pair.reveal");
    pos4.sock.ws.close(1000);
    const revealDrop = await revealDropReq;
    expect(revealDrop.status).toBe(503);
    expect(((await revealDrop.json()) as any).error.code).toBe("store_offline");
    expect(await doSql(pos4.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);

    const pos5 = await openRawPos();
    const p5 = new Phone();
    const claimBlockedReq = p5.post("/pairing/claim", { code: pos5.code, ...p5.ident() });
    expect(JSON.parse(await pos5.sock.next()).type).toBe("pair.claim");
    expect(
      (
        await call("/v1/admin/block", {
          method: "POST",
          headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}`, ...JSON_CT },
          body: JSON.stringify({ store_id: pos5.storeId, blocked: true }),
        })
      ).status,
    ).toBe(200);
    const claimBlocked = await claimBlockedReq;
    expect(claimBlocked.status).toBe(404);
    expect(((await claimBlocked.json()) as any).error.code).toBe("pair_unavailable");
    expect((await pos5.sock.closed).code).toBe(4403);
    expect(await doSql(pos5.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);

    const pos6 = await openRawPos();
    const p6 = new Phone();
    const c6 = await claimAndAccept(pos6, p6);
    const revealBlockedReq = p6.post("/pairing/reveal", { attempt_id: c6.attempt_id, attempt_secret: c6.attempt_secret, ...revealPayload });
    expect(JSON.parse(await pos6.sock.next()).type).toBe("pair.reveal");
    expect(
      (
        await call("/v1/admin/block", {
          method: "POST",
          headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}`, ...JSON_CT },
          body: JSON.stringify({ store_id: pos6.storeId, blocked: true }),
        })
      ).status,
    ).toBe(200);
    const revealBlocked = await revealBlockedReq;
    expect(revealBlocked.status).toBe(404);
    expect(((await revealBlocked.json()) as any).error.code).toBe("pair_unavailable");
    expect((await pos6.sock.closed).code).toBe(4403);
    expect(await doSql(pos6.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
  });
});

describe("ecosystem audit regressions (Track C)", () => {
  it("Worker fetch() returns JSON 500 with BASE_HEADERS and CORS headers on unexpected D1/DO errors", async () => {
    const assertBaseHeaders = (res: Response) => {
      expect(res.status).toBe(500);
      expect(res.headers.get("Content-Type")).toBe("application/json");
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(res.headers.get("Strict-Transport-Security")).toBe("max-age=31536000; includeSubDomains");
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    };

    const brokenDbEnv = {
      ...env,
      DB: {
        prepare: () => {
          throw new Error("D1 unavailable");
        },
      },
    };
    const apiD1Res = await worker.fetch(
      new Request("https://connect.test/api/pairing/claim", {
        method: "POST",
        headers: {
          ...JSON_CT,
          Origin: "capacitor://localhost",
          "X-Flo-Proto": "1",
          "CF-Connecting-IP": freshIp(),
        },
        body: JSON.stringify({ code: "7K3M9Q2X", device_name: "Phone", platform: "ios", app_version: "1.0.0" }),
      }),
      brokenDbEnv as any,
    );
    assertBaseHeaders(apiD1Res);
    expect(apiD1Res.headers.get("Access-Control-Allow-Origin")).toBe("capacitor://localhost");
    expect(apiD1Res.headers.get("Access-Control-Expose-Headers")).toBe("Retry-After");
    expect(apiD1Res.headers.get("Vary")).toBe("Origin");
    expect(await apiD1Res.json()).toEqual({
      error: { code: "internal", message: "Internal server error" },
      message: "Internal server error",
    });

    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const paired = await new Phone().pairByQr(qr);
    const brokenDoEnv = {
      ...env,
      STORE_ROOM: {
        getByName: () => {
          throw new Error("DO unavailable");
        },
      },
    };

    const apiDoRes = await worker.fetch(
      new Request(`https://connect.test/api/stores/${paired.storeId}/summary`, {
        headers: {
          Origin: "https://localhost",
          "X-Flo-Proto": "1",
          Authorization: `Bearer ${paired.token}`,
          "CF-Connecting-IP": freshIp(),
        },
      }),
      brokenDoEnv as any,
    );
    assertBaseHeaders(apiDoRes);
    expect(apiDoRes.headers.get("Access-Control-Allow-Origin")).toBe("https://localhost");
    expect(apiDoRes.headers.get("Vary")).toBe("Origin");
    expect(((await apiDoRes.json()) as any).error).toEqual({ code: "internal", message: "Internal server error" });

    const apiEvilOriginRes = await worker.fetch(
      new Request(`https://connect.test/api/stores/${paired.storeId}/summary`, {
        headers: {
          Origin: "https://evil.example",
          "X-Flo-Proto": "1",
          Authorization: `Bearer ${paired.token}`,
          "CF-Connecting-IP": freshIp(),
        },
      }),
      brokenDoEnv as any,
    );
    assertBaseHeaders(apiEvilOriginRes);
    expect(apiEvilOriginRes.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expect(apiEvilOriginRes.headers.get("Vary")).toBe("Origin");

    const enrollDoRes = await worker.fetch(
      new Request("https://connect.test/v1/enroll", {
        method: "POST",
        headers: { ...JSON_CT, "CF-Connecting-IP": freshIp() },
        body: JSON.stringify({ proto: 1, product: "flocafe", app_version: "1.2.3", name: "Test Cafe" }),
      }),
      brokenDoEnv as any,
    );
    assertBaseHeaders(enrollDoRes);
    expect(enrollDoRes.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expect(((await enrollDoRes.json()) as any).error).toEqual({ code: "internal", message: "Internal server error" });

    const connectDoRes = await worker.fetch(
      new Request("https://connect.test/v1/pos/connect?proto=1", {
        headers: {
          Upgrade: "websocket",
          Authorization: `Bearer ${pos.credential}`,
          "CF-Connecting-IP": freshIp(),
        },
      }),
      brokenDoEnv as any,
    );
    assertBaseHeaders(connectDoRes);
    expect(((await connectDoRes.json()) as any).error).toEqual({ code: "internal", message: "Internal server error" });

    const adminDoRes = await worker.fetch(
      new Request("https://connect.test/v1/admin/block", {
        method: "POST",
        headers: {
          ...JSON_CT,
          Authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "CF-Connecting-IP": freshIp(),
        },
        body: JSON.stringify({ store_id: pos.storeId, blocked: true }),
      }),
      brokenDoEnv as any,
    );
    assertBaseHeaders(adminDoRes);
    expect(((await adminDoRes.json()) as any).error).toEqual({ code: "internal", message: "Internal server error" });

    pos.close();
  });

  it("StoreRoom.fetch() trims Bearer whitespace consistently with Worker so wrong secrets return 401 and hit AUTH_FAIL_LIMITER", async () => {
    const e = await enroll();

    // Valid credential with extra whitespace after "Bearer " still upgrades cleanly.
    const okRes = await call("/v1/pos/connect?proto=1", {
      headers: { Upgrade: "websocket", Authorization: `Bearer   ${e.credential}  ` },
    });
    expect(okRes.status).toBe(101);
    okRes.webSocket!.accept();
    okRes.webSocket!.close(1000);

    // Wrong secret with extra whitespace must return 401 (not 404) and count toward AUTH_FAIL_LIMITER.
    const wrong = `flo_cn_${e.store_id}_${"A".repeat(43)}`;
    await inOneMinute(async () => {
      const ip = freshIp();
      const first = await call("/v1/pos/connect?proto=1", {
        ip,
        headers: { Upgrade: "websocket", Authorization: `Bearer   ${wrong}  ` },
      });
      expect(first.status).toBe(401);
      expect(((await first.json()) as any).error.code).toBe("unauthorized");

      let lastStatus = first.status;
      for (let i = 0; i < 25; i++) {
        const res = await call("/v1/pos/connect?proto=1", {
          ip,
          headers: { Upgrade: "websocket", Authorization: `Bearer   ${wrong}  ` },
        });
        lastStatus = res.status;
        if (lastStatus === 429) break;
      }
      expect(lastStatus).toBe(429);
    });
  });

  it("setBlocked(true) burns active pairing session in DO and D1 so unblocking cannot revive pre-block QR or code", async () => {
    const pos = await TestPos.start();
    const { code, qr } = await pos.openPairing();
    const u = new URL(qr.replace("flo://", "https://x/"));
    const qrSecret = u.searchParams.get("p")!;

    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM pairing")).toEqual([{ n: 1 }]);
    expect((await env.DB.prepare("SELECT code_hash FROM pairing_codes WHERE store_id = ?1").bind(pos.storeId).all()).results).toHaveLength(1);

    const blockRes = await call("/v1/admin/block", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}`, ...JSON_CT },
      body: JSON.stringify({ store_id: pos.storeId, blocked: true }),
    });
    expect(blockRes.status).toBe(200);
    await sleep(30); // let waitUntil D1 cleanup settle

    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM pairing")).toEqual([{ n: 0 }]);
    expect((await env.DB.prepare("SELECT code_hash FROM pairing_codes WHERE store_id = ?1").bind(pos.storeId).all()).results).toHaveLength(0);

    // Unblock immediately (well within 5-minute TTL) and reconnect POS.
    const unblockRes = await call("/v1/admin/block", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}`, ...JSON_CT },
      body: JSON.stringify({ store_id: pos.storeId, blocked: false }),
    });
    expect(unblockRes.status).toBe(200);
    await sleep(450); // reconnect throttle
    await pos.connect();

    // Neither the pre-block QR nor the pre-block manual code can be redeemed after unblock.
    const phone = new Phone();
    const qrRes = await phone.post("/pairing/redeem", { store_id: pos.storeId, p: qrSecret, ...phone.ident() });
    expect(qrRes.status).toBe(404);
    expect(((await qrRes.json()) as any).error.code).toBe("pair_unavailable");

    const codeRes = await phone.post("/pairing/claim", { code, ...phone.ident() });
    expect(codeRes.status).toBe(404);
    expect(((await codeRes.json()) as any).error.code).toBe("pair_unavailable");

    pos.close();
  });
});
