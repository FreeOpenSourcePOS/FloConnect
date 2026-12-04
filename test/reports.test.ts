import { describe, expect, it } from "vitest";
import { b64u } from "../shared/transcript.ts";
import { sleep } from "./helpers.ts";
import { Phone, TestPos, type Paired } from "./ref/harness.ts";
import { decryptReport, newRid } from "./ref/phone.ts";

async function pairedPhone(pos: TestPos, phone = new Phone()): Promise<Paired> {
  const { qr } = await pos.openPairing();
  return phone.pairByQr(qr);
}

const Q = { view: "sales", date: "2026-12-04" };

describe("report relay", () => {
  it("answers in well under a second, with the POS reply untouched", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const t0 = Date.now();
    const { res, rid } = await phone.report(p, Q);
    expect(Date.now() - t0).toBeLessThan(1000);
    expect(res.status).toBe(200);
    const body: any = await res.json();
    expect(Object.keys(body).sort()).toEqual(["ct", "enc", "kid", "n"]);
    expect(body.kid).toBe(p.keyId);
    // The server never saw the numbers: the body is ciphertext.
    expect(JSON.stringify(body)).not.toContain("1234");
    expect((await decryptReport(p.kDev, { storeId: p.storeId, deviceId: p.deviceId, keyId: p.keyId, rid, query: Q }, body)).result.total).toBe(1234.5);
    pos.close();
  });

  it("sends the query in clear and ignores unknown parameters", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const { res } = await phone.report(p, { view: "items", from: "2026-11-01", to: "2026-11-30", group_by: "category", sort_by: "revenue", limit: "007", utm: "x" });
    expect(res.status).toBe(200);
    expect(pos.reportRequests[0]!.query).toEqual({ view: "items", from: "2026-11-01", to: "2026-11-30", group_by: "category", sort_by: "revenue", limit: 7 });
    pos.close();
  });

  it("a store with no POS socket is 503 store_offline at once", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    pos.close();
    await sleep(50);
    const t0 = Date.now();
    const { res } = await phone.report(p, Q);
    expect(res.status).toBe(503);
    expect(((await res.json()) as any).error.code).toBe("store_offline");
    expect(Date.now() - t0).toBeLessThan(1000);
    const sum: any = await (await phone.summary(p)).json();
    expect(sum.connection).toBe("store_offline");
  });

  it("a silent POS gives 504 at the reply timeout, then store_offline", async () => {
    const pos = await TestPos.start({ reports: "silent" });
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const t0 = Date.now();
    const { res } = await phone.report(p, Q);
    expect(res.status).toBe(504);
    expect(((await res.json()) as any).error.code).toBe("pos_timeout");
    expect(Date.now() - t0).toBeGreaterThanOrEqual(250); // POS_REPLY_TIMEOUT_MS is 300 in tests
    const again = await phone.report(p, Q);
    expect(again.res.status).toBe(503);
  });

  it("at most 4 requests are in flight per store; the 5th gets 429 busy", async () => {
    const pos = await TestPos.start({ reports: "silent" });
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const all = await Promise.all(Array.from({ length: 5 }, () => phone.report(p, Q).then((r) => r.res)));
    const statuses = all.map((r) => r.status).sort();
    expect(statuses.filter((s) => s === 429)).toHaveLength(1);
    const busy = all.find((r) => r.status === 429)!;
    expect(((await busy.json()) as any).error.code).toBe("busy");
    expect(pos.reportRequests.length).toBe(4);
    for (const s of statuses.filter((s) => s !== 429)) expect([503, 504]).toContain(s);
  });

  it("limits a device to 30 reports a minute", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    for (let i = 0; i < 30; i++) expect((await phone.report(p, Q)).res.status).toBe(200);
    const over = await phone.report(p, Q);
    expect(over.res.status).toBe(429);
    expect(Number(over.res.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(((await over.res.json()) as any).error.code).toBe("rate_limited");
    pos.close();
  });

  it("limits a store to 120 reports a minute across devices", async () => {
    const pos = await TestPos.start();
    const devices: Array<{ phone: Phone; p: Paired }> = [];
    for (let i = 0; i < 5; i++) {
      const phone = new Phone();
      devices.push({ phone, p: await pairedPhone(pos, phone) });
    }
    for (const d of devices.slice(0, 4)) for (let i = 0; i < 30; i++) expect((await d.phone.report(d.p, Q)).res.status).toBe(200);
    const over = await devices[4]!.phone.report(devices[4]!.p, Q);
    expect(over.res.status).toBe(429);
    pos.close();
  }, 20_000);

  it("passes a POS error through in clear, but never lets the POS fake a 401", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    pos.rawReport = () => ({ ok: false, code: "invalid_date_range", status: 400 });
    const bad = await phone.report(p, Q);
    expect(bad.res.status).toBe(400);
    expect(((await bad.res.json()) as any).error.code).toBe("invalid_date_range");
    pos.rawReport = () => ({ ok: false, code: "device_revoked", status: 401 });
    expect((await phone.report(p, Q)).res.status).toBe(502);
    pos.rawReport = () => ({ ok: true, payload: { total: 1 } });
    const plain = await phone.report(p, Q);
    expect(plain.res.status).toBe(502);
    expect(((await plain.res.json()) as any).error.code).toBe("bad_reply");
    pos.close();
  });

  it("replies up to 1 MiB pass; a bigger frame is refused with 502 reply_too_large", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const big = (n: number) => () => ({ ok: true as const, payload: { enc: 1, kid: p.keyId, n: b64u(new Uint8Array(12)), ct: "A".repeat(n) } });
    pos.rawReport = big(900_000);
    const fits = await phone.report(p, Q);
    expect(fits.res.status).toBe(200);
    expect(((await fits.res.json()) as any).ct.length).toBe(900_000);
    pos.rawReport = big(1_100_000);
    const tooBig = await phone.report(p, Q);
    expect(tooBig.res.status).toBe(502);
    expect(((await tooBig.res.json()) as any).error.code).toBe("reply_too_large");
  });
});

describe("tampering is detected by the phone", () => {
  async function setup() {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const { res, rid } = await phone.report(p, Q);
    const body: any = await res.json();
    const ctx = { storeId: p.storeId, deviceId: p.deviceId, keyId: p.keyId, rid, query: Q };
    return { pos, phone, p, body, ctx };
  }
  const flip = (s: string) => (s[0] === "A" ? "B" : "A") + s.slice(1);

  it("accepts the honest reply and rejects any changed byte or expectation", async () => {
    const { pos, p, body, ctx } = await setup();
    await expect(decryptReport(p.kDev, ctx, body)).resolves.toBeTruthy();
    await expect(decryptReport(p.kDev, ctx, { ...body, ct: flip(body.ct) })).rejects.toThrow();
    await expect(decryptReport(p.kDev, ctx, { ...body, n: flip(body.n) })).rejects.toThrow();
    await expect(decryptReport(p.kDev, ctx, { ...body, kid: "AAAAAAAAAAA" })).rejects.toThrow();
    await expect(decryptReport(p.kDev, { ...ctx, rid: newRid() }, body)).rejects.toThrow(); // replay for another request
    await expect(decryptReport(p.kDev, { ...ctx, query: { ...Q, date: "2026-12-03" } }, body)).rejects.toThrow();
    await expect(decryptReport(p.kDev, { ...ctx, deviceId: "0".repeat(16) }, body)).rejects.toThrow();
    await expect(decryptReport(p.kDev, { ...ctx, storeId: "f".repeat(24) }, body)).rejects.toThrow();
    pos.close();
  });

  it("rejects a reply whose generated_at is over 5 minutes old", async () => {
    const { pos, phone, p } = await setup();
    pos.generatedAt = () => new Date(Date.now() - 6 * 60_000).toISOString();
    const { res, rid } = await phone.report(p, Q);
    await expect(decryptReport(p.kDev, { storeId: p.storeId, deviceId: p.deviceId, keyId: p.keyId, rid, query: Q }, (await res.json()) as any)).rejects.toThrow(/old/);
    pos.close();
  });

  it("a relay that changes the query or rid on the way to the POS is caught", async () => {
    const { pos, phone, p } = await setup();
    for (const tamper of [
      (r: any) => ({ ...r, query: { ...r.query, date: "2026-01-01" } }),
      (r: any) => ({ ...r, rid: newRid() }),
    ]) {
      pos.tamper = tamper;
      const { res, rid } = await phone.report(p, Q);
      expect(res.status).toBe(200);
      await expect(decryptReport(p.kDev, { storeId: p.storeId, deviceId: p.deviceId, keyId: p.keyId, rid, query: Q }, (await res.json()) as any)).rejects.toThrow();
    }
    pos.close();
  });

  it("a ciphertext made for another device is refused by the server, and fails on the phone anyway", async () => {
    const { pos, phone, p } = await setup();
    const other = await pairedPhone(pos);
    pos.tamper = (r) => ({ ...r, device_id: other.deviceId, kid: undefined });
    const { res, rid } = await phone.report(p, Q);
    expect(res.status).toBe(502); // the server checks `kid` against this device's key_id
    // Even if a malicious server skipped that check, the AAD binds device_id and key_id.
    const raw = await pos.crypto.encryptReport({ rid, device_id: other.deviceId, query: Q }, { generated_at: new Date().toISOString() });
    await expect(decryptReport(p.kDev, { storeId: p.storeId, deviceId: p.deviceId, keyId: p.keyId, rid, query: Q }, raw)).rejects.toThrow();
    pos.close();
  });
});
