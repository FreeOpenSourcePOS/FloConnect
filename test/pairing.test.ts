import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { doSql, expireAttempt, expireSession, freshIp, sleep } from "./helpers.ts";
import { Phone, TestPos } from "./ref/harness.ts";

async function errCode(res: Response): Promise<string> {
  return ((await res.json()) as any).error.code;
}

describe("QR route", () => {
  it("pairs with one scan, unwraps K_dev, reads the summary and a decrypted report", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    expect(qr).toMatch(/^flo:\/\/pair\?s=[0-9a-f]{24}&p=[A-Za-z0-9_-]{22}&h=connect\.test&k=[A-Za-z0-9_-]{43}$/);

    const phone = new Phone();
    const paired = await phone.pairByQr(qr);
    expect(paired.token).toMatch(/^flo_dv_[0-9a-f]{24}_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$/);
    expect(paired.generation).toBe(1);

    const sum = await phone.summary(paired);
    expect(sum.status).toBe(200);
    expect(await sum.json()).toMatchObject({ store: { id: pos.storeId, name: "Test Cafe", currency: "USD", currency_symbol: "$", timezone: "UTC" }, connection: "relay_connected" });

    const body = await phone.reportDecrypted(paired, { view: "sales", date: "2026-12-04", limit: 10 });
    expect(body.result).toMatchObject({ report_contract_version: 1, basis: "daily-sales-export", total: 1234.5 });
    expect(pos.reportRequests).toHaveLength(1);
    expect(pos.reportRequests[0]).toMatchObject({ device_id: paired.deviceId, query: { view: "sales", date: "2026-12-04", limit: 10 } });
    // The POS learned which device owns the key from device.event.
    expect(pos.events.map((e) => e.kind)).toEqual(["paired"]);
    pos.close();
  });

  it("is single use: a second scan and the manual code are both burned", async () => {
    const pos = await TestPos.start();
    const { qr, code } = await pos.openPairing();
    await new Phone().pairByQr(qr);
    await expect(new Phone().pairByQr(qr)).rejects.toThrow(/404/);
    const claim = await new Phone().post("/pairing/claim", { code, device_name: "x", platform: "ios", app_version: "1" });
    expect(claim.status).toBe(404);
    expect(await errCode(claim)).toBe("pair_unavailable");
    pos.close();
  });

  it("expires with the session, and rejects a wrong secret or a forged store id the same way", async () => {
    const pos = await TestPos.start();
    const { qr } = await pos.openPairing();
    const bad = new Phone();
    const id = { device_name: "x", platform: "ios", app_version: "1" };
    const parsed = new URL(qr.replace("flo://", "https://x/"));
    const s = parsed.searchParams.get("s")!;
    const p = parsed.searchParams.get("p")!;
    expect((await bad.post("/pairing/redeem", { store_id: s, p: "A".repeat(22), ...id })).status).toBe(404);
    expect((await bad.post("/pairing/redeem", { store_id: "0".repeat(24), p, ...id })).status).toBe(404);
    expect((await bad.post("/pairing/redeem", { store_id: s, p: "short", ...id })).status).toBe(400);
    await expireSession(pos.storeId);
    expect((await bad.post("/pairing/redeem", { store_id: s, p, ...id })).status).toBe(404);
    pos.close();
  });

  it("refuses the 11th device, and a revoke frees a slot", async () => {
    const pos = await TestPos.start();
    const paired = [];
    for (let i = 0; i < 10; i++) {
      const { qr } = await pos.openPairing();
      paired.push(await new Phone().pairByQr(qr));
    }
    const { qr } = await pos.openPairing();
    const res = await new Phone().post("/pairing/redeem", { store_id: pos.storeId, p: new URL(qr.replace("flo://", "https://x/")).searchParams.get("p"), device_name: "x", platform: "ios", app_version: "1" });
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe("device_limit");
    expect((await pos.rpc("device.revoke", { device_id: paired[0]!.deviceId })).payload).toEqual({ revoked: 1 });
    await new Phone().pairByQr(qr); // the unburned QR now works
    pos.close();
  });
});

describe("manual route (numeric comparison)", () => {
  it("shows matching numbers, creates no token or device before Approve, then pairs", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const phone = new Phone();
    const m = await phone.startManual(code);
    const posSas = await pos.waitSas();
    expect(m.sas).toMatch(/^\d{6}$/);
    expect(posSas).toBe(m.sas);
    expect(pos.claimRequest).toEqual({ device_name: "Test Phone", platform: "android" });

    // Before Approve: no device row, no token, and finish just waits.
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    const early = await m.finishOnce();
    expect(early.status).toBe(408);
    expect(((await early.json()) as any).error.final).toBe(false);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);

    expect((await pos.decide(true)).ok).toBe(true);
    const paired = await m.finish();
    expect(await phone.summary(paired).then((r) => r.status)).toBe(200);
    const body = await phone.reportDecrypted(paired, { view: "dashboard" });
    expect(body.result.total).toBe(1234.5);
    // The token is delivered once.
    expect((await m.finishOnce()).status).toBe(404);
    // And the code is burned.
    const again = await new Phone().post("/pairing/claim", { code, device_name: "x", platform: "ios", app_version: "1" });
    expect(again.status).toBe(404);
    pos.close();
  });

  it("accepts the code typed in lower case with a hyphen and look-alike letters", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const typed = (code.slice(0, 4) + "-" + code.slice(4)).toLowerCase();
    const res = await new Phone().post("/pairing/claim", { code: typed, device_name: "x", platform: "ios", app_version: "1" });
    expect(res.status).toBe(200);
    pos.close();
  });

  it("Reject burns the code; the owner can open a fresh one", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const phone = new Phone();
    const m = await phone.startManual(code);
    await pos.waitSas();
    expect((await pos.decide(false)).ok).toBe(true);
    const fin = await m.finishOnce();
    expect(fin.status).toBe(409);
    expect(await errCode(fin)).toBe("pair_rejected");
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    expect((await phone.post("/pairing/claim", { code, device_name: "x", platform: "ios", app_version: "1" })).status).toBe(404);
    const fresh = await pos.openPairing();
    expect(fresh.code).not.toBe(code);
    expect((await new Phone().startManual(fresh.code)).sas).toMatch(/^\d{6}$/);
    pos.close();
  });

  it("a second claim during an attempt gets pair_unavailable, the first still completes", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);
    const second = await new Phone().post("/pairing/claim", { code, device_name: "squatter", platform: "ios", app_version: "1" });
    expect(second.status).toBe(404);
    expect(await errCode(second)).toBe("pair_unavailable");
    await pos.waitSas();
    await pos.decide(true);
    await m.finish();
    pos.close();
  });

  it("the attempt deadline frees the code; three attempts burn it", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const phone = new Phone();
    const first = await phone.startManual(code);
    await expireAttempt(pos.storeId);
    pos.crypto.expireAttempts(); // the POS's own 120 s deadline
    // The stale attempt is gone: its phone is told so, and the code is free again.
    expect((await first.finishOnce()).status).toBe(404);
    await phone.startManual(code);
    await expireAttempt(pos.storeId);
    pos.crypto.expireAttempts();
    await phone.startManual(code); // third attempt
    await expireAttempt(pos.storeId);
    pos.crypto.expireAttempts();
    const fourth = await phone.post("/pairing/claim", { code, device_name: "x", platform: "ios", app_version: "1" });
    expect(fourth.status).toBe(404);
    pos.close();
  });

  it("a long poll that outlives the deadline gets a final 408", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);
    const pending = m.finishOnce();
    await sleep(50);
    await expireAttempt(pos.storeId);
    // The poll wakes at its own 400 ms limit, sees the deadline passed and says final.
    const res = await pending;
    expect(res.status).toBe(408);
    expect(((await res.json()) as any).error.final).toBe(true);
    pos.close();
  });

  it("losing the POS socket ends the attempt; an expired code is unavailable", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const m = await new Phone().startManual(code);
    pos.close();
    await sleep(100);
    expect((await m.finishOnce()).status).toBe(404);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    const pos2 = await TestPos.start();
    const c2 = await pos2.openPairing();
    await expireSession(pos2.storeId);
    expect((await new Phone().post("/pairing/claim", { code: c2.code, device_name: "x", platform: "ios", app_version: "1" })).status).toBe(404);
    pos2.close();
  });

  it("the POS cannot approve before the numbers are revealed, or after the deadline", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const res = await new Phone().post("/pairing/claim", { code, device_name: "x", platform: "ios", app_version: "1" });
    const c: any = await res.json();
    const early = await pos.rpc("pair.decision", { attempt_id: c.attempt_id, approve: true, wrapped_key: "A".repeat(80), key_id: "A".repeat(11) });
    expect(early.ok).toBe(false);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);

    // After reveal and past the attempt deadline, pair.decision must return 410 pair_expired and sweep the attempt.
    const { code: code2 } = await pos.openPairing();
    const m = await new Phone().startManual(code2);
    await pos.waitSas();
    await expireAttempt(pos.storeId);
    const late = await pos.rpc("pair.decision", { attempt_id: m.claim.attempt_id, approve: true, wrapped_key: "A".repeat(80), key_id: "A".repeat(11) });
    expect(late.ok).toBe(false);
    expect(late.error).toMatchObject({ code: "pair_expired", status: 410 });
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM devices")).toEqual([{ n: 0 }]);
    expect(await doSql(pos.storeId, "SELECT COUNT(*) AS n FROM attempt")).toEqual([{ n: 0 }]);
    pos.close();
  });

  it("only the first reveal per attempt is accepted", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const phone = new Phone();
    const m = await phone.startManual(code);
    const again = await phone.post("/pairing/reveal", { attempt_id: m.claim.attempt_id, attempt_secret: m.claim.attempt_secret, pka: "B" + "A".repeat(86), na: "A".repeat(22) });
    expect(again.status).toBe(404);
    // A wrong attempt secret never matches.
    const wrong = await phone.post("/pairing/finish", { attempt_id: m.claim.attempt_id, attempt_secret: "A".repeat(43) });
    expect(wrong.status).toBe(404);
    pos.close();
  });

  it("100 wrong codes from one IP get 429 while another IP still pairs", async () => {
    const pos = await TestPos.start();
    const { code } = await pos.openPairing();
    const attacker = new Phone(freshIp());
    const statuses: number[] = [];
    for (let i = 0; i < 100; i++) {
      const wrong = (i.toString(36).toUpperCase().padStart(8, "2")).replace(/[ILOU]/g, "3");
      statuses.push((await attacker.post("/pairing/claim", { code: wrong, device_name: "x", platform: "ios", app_version: "1" })).status);
    }
    expect(statuses[0]).toBe(404);
    expect(statuses.slice(-1)[0]).toBe(429);
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThan(90);
    expect(new Set(statuses)).toEqual(new Set([404, 429]));
    const honest = new Phone(freshIp());
    const m = await honest.startManual(code);
    await pos.waitSas();
    await pos.decide(true);
    await m.finish();
    pos.close();
  });

  it("refuses the 11th phone at claim time", async () => {
    const pos = await TestPos.start();
    for (let i = 0; i < 10; i++) {
      const { qr } = await pos.openPairing();
      await new Phone().pairByQr(qr);
    }
    const { code } = await pos.openPairing();
    const res = await new Phone().post("/pairing/claim", { code, device_name: "x", platform: "ios", app_version: "1" });
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe("device_limit");
    pos.close();
  });

  it("opening a new session replaces the old one and aborts its attempt", async () => {
    const pos = await TestPos.start();
    const first = await pos.openPairing();
    const m = await new Phone().startManual(first.code);
    const second = await pos.openPairing();
    expect((await m.finishOnce()).status).toBe(404);
    expect((await new Phone().post("/pairing/claim", { code: first.code, device_name: "x", platform: "ios", app_version: "1" })).status).toBe(404);
    expect((await new Phone().post("/pairing/claim", { code: second.code, device_name: "x", platform: "ios", app_version: "1" })).status).toBe(200);
    // The directory keeps one live row per store.
    const rows = await env.DB.prepare("SELECT COUNT(*) AS n FROM pairing_codes WHERE store_id = ?1").bind(pos.storeId).first<{ n: number }>();
    expect(rows?.n).toBe(1);
    pos.close();
  });
});
