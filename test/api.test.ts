import { describe, expect, it } from "vitest";
import { DEFAULT_SERVER_ORIGIN, normalizeServerUrl, qrHostNeedsConfirm, sameOrigin } from "../shared/server-url.ts";
import { call, doSql, freshIp, inOneMinute, sleep } from "./helpers.ts";
import { Phone, TestPos, type Paired } from "./ref/harness.ts";

async function pairedPhone(pos: TestPos, phone = new Phone()): Promise<Paired> {
  const { qr } = await pos.openPairing();
  return phone.pairByQr(qr);
}
const Q = { view: "dashboard" };
const codeOf = async (r: Response) => ((await r.json()) as any).error.code;

describe("protocol gate and CORS", () => {
  it("answers 426 app_update_required without a current X-Flo-Proto", async () => {
    for (const headers of [{} as Record<string, string>, { "X-Flo-Proto": "0" }, { "X-Flo-Proto": "abc" }]) {
      const res = await call("/api/pairing/claim", { method: "POST", headers, body: "{}" });
      expect(res.status).toBe(426);
      const body: any = await res.json();
      expect(body.error).toMatchObject({ code: "app_update_required", min_version: "0.0.0" });
      expect(typeof body.message).toBe("string");
    }
  });

  it("allows the app origins only, never a wildcard", async () => {
    for (const origin of ["capacitor://localhost", "https://localhost", "http://localhost"]) {
      const pre = await call("/api/stores/" + "a".repeat(24) + "/summary", {
        method: "OPTIONS",
        headers: { Origin: origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization, x-flo-proto, x-flo-rid" },
      });
      expect(pre.status).toBe(204);
      expect(pre.headers.get("Access-Control-Allow-Origin")).toBe(origin);
      expect(pre.headers.get("Access-Control-Allow-Headers")).toMatch(/X-Flo-Proto/);
      expect(pre.headers.get("Access-Control-Allow-Headers")).toMatch(/X-Flo-Rid/);
      expect(pre.headers.get("Access-Control-Allow-Methods")).toMatch(/DELETE/);
    }
    const evil = await call("/api/pairing/claim", { method: "OPTIONS", headers: { Origin: "https://evil.example" } });
    expect(evil.status).toBe(403);
    expect(evil.headers.get("Access-Control-Allow-Origin")).toBeNull();

    const real = await call("/api/pairing/claim", { method: "POST", headers: { Origin: "capacitor://localhost", "X-Flo-Proto": "1" }, body: "{}" });
    expect(real.headers.get("Access-Control-Allow-Origin")).toBe("capacitor://localhost");
    expect(real.headers.get("Access-Control-Expose-Headers")).toBe("Retry-After");
    const other = await call("/api/pairing/claim", { method: "POST", headers: { Origin: "https://evil.example", "X-Flo-Proto": "1" }, body: "{}" });
    expect(other.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expect(real.headers.get("Cache-Control")).toBe("no-store");
  });

  it("limits request bodies to 4 KiB and rejects bad JSON", async () => {
    const phone = new Phone();
    const big = await phone.post("/pairing/claim", { code: "7K3M9Q2X", device_name: "x".repeat(5000), platform: "ios", app_version: "1" });
    expect(big.status).toBe(413);
    expect(await codeOf(big)).toBe("payload_too_large");
    expect((await phone.api("/pairing/claim", { method: "POST", body: "{nope" })).status).toBe(400);
    expect((await phone.post("/pairing/claim", { code: "7K3M9Q2X", device_name: "", platform: "ios", app_version: "1" })).status).toBe(400);
    expect((await phone.api("/pairing/claim", { method: "GET" })).status).toBe(405);
    expect((await phone.api("/nope")).status).toBe(404);
  });

  it("rejects non-canonical multi-slash and trailing-slash /api/* paths with 404", async () => {
    const pos = await TestPos.start();
    const { code, qr } = await pos.openPairing();
    const phone = new Phone();
    const p = await phone.pairByQr(qr);
    const claimBody = JSON.stringify({ code, ...phone.ident() });
    const headers = { "X-Flo-Proto": "1", "Content-Type": "application/json" };

    for (const path of ["/api//pairing/claim", "/api/pairing/claim/", "/api///pairing///redeem/"]) {
      const res = await call(path, { method: "POST", ip: phone.ip, headers, body: claimBody });
      expect(res.status, path).toBe(404);
      expect(await codeOf(res), path).toBe("not_found");
    }
    for (const path of [`/api//stores/${p.storeId}/summary`, `/api/stores/${p.storeId}/summary/`, `/api/stores/${p.storeId}/live//report?view=sales`]) {
      const res = await call(path, { method: "GET", ip: phone.ip, headers: { "X-Flo-Proto": "1", Authorization: `Bearer ${p.token}` } });
      expect(res.status, path).toBe(404);
      expect(await codeOf(res), path).toBe("not_found");
    }
    pos.close();
  });
});

describe("device auth", () => {
  it("rejects missing, malformed, wrong and cross-store tokens with 401 and never reaches a POS", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const sum = (token?: string, store = p.storeId) => phone.api(`/stores/${store}/summary`, {}, token);
    expect((await sum()).status).toBe(401);
    expect((await sum("nope")).status).toBe(401);
    const wrongSecret = p.token.slice(0, -4) + (p.token.endsWith("AAAA") ? "BBBB" : "AAAA");
    const r = await sum(wrongSecret);
    expect(r.status).toBe(401);
    expect(await codeOf(r)).toBe("unauthorized");

    // A token for store A on store B's path.
    const posB = await TestPos.start();
    const pB = await pairedPhone(posB);
    expect((await sum(p.token, pB.storeId)).status).toBe(401);
    expect((await sum(pB.token, p.storeId)).status).toBe(401);
    // A forged store id never creates a DO.
    expect((await sum(p.token, "0".repeat(24))).status).toBe(401);
    expect(pos.reportRequests).toHaveLength(0);
    pos.close();
    posB.close();
  });

  it("answers 429 once an IP piles up bad tokens", async () => {
    await inOneMinute(async () => {
      const ip = freshIp();
      const phone = new Phone(ip);
      const fake = `flo_dv_${"a".repeat(24)}_${"b".repeat(16)}_${"C".repeat(43)}`;
      let last = 0;
      for (let i = 0; i < 25; i++) last = (await phone.api(`/stores/${"a".repeat(24)}/summary`, {}, fake)).status;
      expect(last).toBe(429);
    });
  });

  it("the summary is profile plus connection, and never asks the POS", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const res = await phone.summary(p);
    expect(await res.json()).toEqual({
      store: { id: pos.storeId, name: "Test Cafe", currency: "USD", currency_symbol: "$", locale: "en-US", timezone: "UTC", business_day_start: "04:00" },
      connection: "relay_connected",
      generation: 1,
    });
    expect(pos.reportRequests).toHaveLength(0);
    // last_used_day is written once per day, not per request.
    const [row] = await doSql(pos.storeId, "SELECT last_used_day FROM devices WHERE device_id = ?", p.deviceId);
    expect(row.last_used_day).toBe(new Date().toISOString().slice(0, 10));
    pos.close();
  });

  it("validates the report request", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const get = (qs: string, rid: string | null = "A".repeat(22)) =>
      phone.api(`/stores/${p.storeId}/live/report?${qs}`, {}, p.token, rid ? { "X-Flo-Rid": rid } : {});
    expect((await get("view=dashboard", null)).status).toBe(400); // no rid
    expect((await get("view=dashboard", "short")).status).toBe(400);
    expect((await get("date=2026-12-04")).status).toBe(400); // no view
    expect((await get("view=Dash%20board")).status).toBe(400);
    expect((await get("view=sales&date=tomorrow")).status).toBe(400);
    expect((await get("view=sales&view=items")).status).toBe(400); // repeated key
    expect((await get("view=sales&limit=1000")).status).toBe(400);
    expect((await get("view=sales")).status).toBe(200);
    expect((await phone.api(`/stores/${p.storeId}/live/report`, { method: "POST" }, p.token)).status).toBe(405);
    pos.close();
  });
});

describe("revocation", () => {
  it("a POS revoke gives 401 device_revoked on the next call and no new ciphertext", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const keep = await pairedPhone(pos);
    expect((await phone.report(p, Q)).res.status).toBe(200);
    const before = pos.reportRequests.length;
    const list = await pos.rpc("devices.list", {});
    expect(list.payload.devices.map((d: any) => d.device_id).sort()).toEqual([p.deviceId, keep.deviceId].sort());
    expect(list.payload.devices[0]).toHaveProperty("key_id");

    expect((await pos.rpc("device.revoke", { device_id: p.deviceId })).payload).toEqual({ revoked: 1 });
    for (const res of [(await phone.report(p, Q)).res, await phone.summary(p), await phone.api(`/stores/${p.storeId}/device`, { method: "DELETE" }, p.token)]) {
      expect(res.status).toBe(401);
      expect(await codeOf(res)).toBe("device_revoked");
    }
    expect(pos.reportRequests).toHaveLength(before); // the POS was never asked again
    expect(pos.crypto.keys.has(p.deviceId)).toBe(false); // and it dropped that device's key
    expect(pos.crypto.keys.has(keep.deviceId)).toBe(true);
    expect((await phone.report(keep, Q)).res.status).toBe(200); // others are untouched
    expect((await pos.rpc("device.revoke", { device_id: p.deviceId })).payload).toEqual({ revoked: 0 });
    pos.close();
  });

  it("the phone can unpair itself, and the POS drops its key", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const del = await phone.api(`/stores/${p.storeId}/device`, { method: "DELETE" }, p.token);
    expect(del.status).toBe(200);
    expect(await del.json()).toEqual({ revoked: 1 });
    await sleep(20);
    expect(pos.events.at(-1)?.kind).toBe("revoked");
    expect(pos.crypto.keys.has(p.deviceId)).toBe(false);
    expect((await phone.summary(p)).status).toBe(401);
    pos.close();
  });

  it("pair.open with revoke_all revokes everything and starts a new generation", async () => {
    const pos = await TestPos.start();
    const a = await pairedPhone(pos);
    const b = await pairedPhone(pos);
    const { qr } = await pos.openPairing(true);
    const phone = new Phone();
    expect((await phone.summary(a)).status).toBe(401);
    expect((await phone.summary(b)).status).toBe(401);
    expect(pos.crypto.keys.size).toBe(0);
    const c = await phone.pairByQr(qr);
    expect(c.generation).toBe(2);
    expect((await phone.summary(c)).status).toBe(200);
    pos.close();
  });

  it("device.revoke with all:true", async () => {
    const pos = await TestPos.start();
    await pairedPhone(pos);
    await pairedPhone(pos);
    expect((await pos.rpc("device.revoke", { all: true })).payload).toEqual({ revoked: 2 });
    expect((await pos.rpc("devices.list", {})).payload.devices).toEqual([]);
    expect((await pos.rpc("device.revoke", { device_id: "nope" })).ok).toBe(false);
    pos.close();
  });

  it("an operator block stops the phone API with 403", async () => {
    const pos = await TestPos.start();
    const phone = new Phone();
    const p = await pairedPhone(pos, phone);
    const res = await call("/v1/admin/block", {
      method: "POST",
      headers: { Authorization: "Bearer test-admin-token", "Content-Type": "application/json" },
      body: JSON.stringify({ store_id: pos.storeId, blocked: true }),
    });
    expect(res.status).toBe(200);
    expect((await phone.summary(p)).status).toBe(403);
    expect((await phone.report(p, Q)).res.status).toBe(403);
  });
});

describe("Server URL rules", () => {
  it("accepts a bare https origin and normalises it", () => {
    expect(normalizeServerUrl("https://Connect.Flo.Best/")).toEqual({ ok: true, origin: "https://connect.flo.best", host: "connect.flo.best" });
    expect(normalizeServerUrl(" https://connect.example.com:8443 ")).toMatchObject({ ok: true, origin: "https://connect.example.com:8443" });
    expect(normalizeServerUrl("https://123.cafe")).toEqual({ ok: true, origin: "https://123.cafe", host: "123.cafe" });
    expect(normalizeServerUrl("https://42.de")).toEqual({ ok: true, origin: "https://42.de", host: "42.de" });
    expect(normalizeServerUrl("https://0x1.cafe")).toEqual({ ok: true, origin: "https://0x1.cafe", host: "0x1.cafe" });
    expect(normalizeServerUrl(DEFAULT_SERVER_ORIGIN).ok).toBe(true);
  });

  it("rejects http, userinfo, IP literals, localhost, paths, queries and fragments", () => {
    const reason = (s: string) => (normalizeServerUrl(s) as any).reason;
    expect(reason("http://connect.flo.best")).toBe("not_https");
    expect(reason("https://user:pw@connect.flo.best")).toBe("userinfo");
    expect(reason("https://user@connect.flo.best")).toBe("userinfo");
    expect(reason("https://10.0.0.1")).toBe("ip_literal");
    expect(reason("https://[::1]")).toBe("ip_literal");
    expect(reason("https://2130706433")).toBe("ip_literal");
    expect(reason("https://0x7f.0.0.1")).toBe("ip_literal");
    expect(reason("https://0x7f000001")).toBe("ip_literal");
    expect(reason("https://localhost")).toBe("localhost");
    expect(reason("https://printer.localhost")).toBe("localhost");
    expect(reason("https://intranet")).toBe("localhost");
    expect(reason("https://localhost.")).toBe("invalid");
    expect(reason("https://foo.localhost.")).toBe("invalid");
    expect(reason("https://intranet.")).toBe("invalid");
    expect(reason("https://connect.flo.best.")).toBe("invalid");
    expect(reason("https://.intranet")).toBe("invalid");
    expect(reason("https://foo..bar")).toBe("invalid");
    expect(reason("https://..")).toBe("invalid");
    expect(reason("https://connect.flo.best/api")).toBe("not_bare_origin");
    expect(reason("https://connect.flo.best/?x=1")).toBe("not_bare_origin");
    expect(reason("https://connect.flo.best#x")).toBe("not_bare_origin");
    expect(reason("")).toBe("empty");
    expect(reason("not a url")).toBe("invalid");
  });

  it("a QR with a custom host asks for confirmation; the default and the saved host do not", () => {
    expect(qrHostNeedsConfirm("connect.flo.best", null)).toBe(false);
    expect(qrHostNeedsConfirm("CONNECT.flo.best", null)).toBe(false);
    expect(qrHostNeedsConfirm("flo.example.com", null)).toBe(true);
    expect(qrHostNeedsConfirm("flo.example.com", "https://flo.example.com")).toBe(false);
    expect(qrHostNeedsConfirm("other.example.com", "https://flo.example.com")).toBe(true);
  });

  it("a token goes only to the origin saved with its store", () => {
    expect(sameOrigin("https://connect.flo.best", "https://connect.flo.best/api/stores/x/summary")).toBe(true);
    expect(sameOrigin("https://connect.flo.best", "https://evil.example/api/stores/x/summary")).toBe(false);
    expect(sameOrigin("https://connect.flo.best", "http://connect.flo.best/api")).toBe(false);
  });
});
