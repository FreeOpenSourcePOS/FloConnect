import { env } from "cloudflare:workers";
import { listDurableObjectIds } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { parseCredential } from "../shared/protocol.ts";
import { verifyStoreId } from "../src/crypto.ts";
import { call, enroll, freshIp, inOneMinute } from "./helpers.ts";

const JSON_CT = { "Content-Type": "application/json" };
const body = (over: object = {}) =>
  JSON.stringify({ proto: 1, product: "flocafe", app_version: "1.2.3", name: "Cafe", ...over });

describe("healthz", () => {
  it("answers without touching any binding", async () => {
    const res = await call("/healthz");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, proto: 1 });
    expect(res.headers.get("Cache-Control")).toBe("no-store");
  });
});

describe("enrolment", () => {
  it("mints a MAC-checked store id and a credential, and writes the directory row", async () => {
    const { store_id, credential } = await enroll();
    expect(store_id).toMatch(/^[0-9a-f]{24}$/);
    expect(await verifyStoreId(env.STORE_ID_SECRET, store_id)).toBe(true);
    expect(parseCredential(credential)?.storeId).toBe(store_id);
    const row = await env.DB.prepare("SELECT product, status FROM stores WHERE store_id = ?").bind(store_id).first();
    expect(row).toEqual({ product: "flocafe", status: "active" });
  });

  it("stores only a hash of the secret", async () => {
    const { store_id, credential } = await enroll();
    const secret = parseCredential(credential)!.secret;
    const { runInDurableObject } = await import("cloudflare:test");
    const stored = await runInDurableObject(env.STORE_ROOM.getByName(store_id), (_i, state) =>
      JSON.stringify(state.storage.sql.exec("SELECT * FROM meta").toArray()),
    );
    expect(stored).not.toContain(secret);
    expect(stored).toContain("cred_hash");
  });

  it("limits enrolment per IP (3 per minute)", async () => {
    await inOneMinute(async () => {
      const ip = freshIp();
      for (let i = 0; i < 3; i++) expect((await call("/v1/enroll", { method: "POST", ip, headers: JSON_CT, body: body() })).status).toBe(201);
      const res = await call("/v1/enroll", { method: "POST", ip, headers: JSON_CT, body: body() });
      expect(res.status).toBe(429);
      expect(res.headers.get("Retry-After")).toBeTruthy();
      // another IP is unaffected
      expect((await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: body() })).status).toBe(201);
    });
  });

  it("validates the body and rejects browser/non-JSON POSTs", async () => {
    expect((await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: "nope" })).status).toBe(400);
    expect((await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: body({ product: "x" }) })).status).toBe(400);
    expect((await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: "x".repeat(5000) })).status).toBe(413);
    expect((await call("/v1/enroll", { method: "POST", body: body() })).status).toBe(415);
    expect((await call("/v1/enroll", { method: "POST", headers: { "Content-Type": "text/plain" }, body: body() })).status).toBe(415);
    expect((await call("/v1/enroll", { method: "POST", headers: { ...JSON_CT, Origin: "https://evil.example" }, body: body() })).status).toBe(403);
    expect((await call("/v1/enroll", { method: "GET" })).status).toBe(405);
  });

  it("rejects an old protocol with 426 and the update message", async () => {
    const res = await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: body({ proto: 0 }) });
    expect(res.status).toBe(426);
    expect(await res.json()).toEqual({
      error: { code: "pos_update_required", message: "Please update FloCafe", min_version: "1.0.0" },
      message: "Please update FloCafe", // top-level copy for RevFlo's error parser
    });
  });

  it("applies the global daily cap from D1 and recovers when it is raised", async () => {
    const day = new Date().toISOString().slice(0, 10);
    await env.DB.prepare("INSERT OR IGNORE INTO enroll_counts (day, n) VALUES (?, 0)").bind(day).run();
    const used = (await env.DB.prepare("SELECT n FROM enroll_counts WHERE day = ?").bind(day).first<{ n: number }>())!.n;
    try {
      await env.DB.prepare("INSERT OR REPLACE INTO settings (k, v) VALUES ('enroll_daily_cap', ?)").bind(String(used + 1)).run();
      expect((await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: body() })).status).toBe(201);
      const capped = await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: body() });
      expect(capped.status).toBe(503);
      expect(((await capped.json()) as any).error.code).toBe("enrol_capped");
      expect(Number(capped.headers.get("Retry-After"))).toBeGreaterThan(0);

      await env.DB.prepare("UPDATE settings SET v = ? WHERE k = 'enroll_daily_cap'").bind(String(used + 5)).run();
      expect((await call("/v1/enroll", { method: "POST", headers: JSON_CT, body: body() })).status).toBe(201);
    } finally {
      await env.DB.prepare("DELETE FROM settings WHERE k = 'enroll_daily_cap'").run();
    }
  });

  it("a forged store_id gets 404 and creates no Durable Object", async () => {
    const before = (await listDurableObjectIds(env.STORE_ROOM)).length;
    const forged = "0123456789abcdef01234567";
    const secret = "A".repeat(43);
    const res = await call("/v1/pos/connect?proto=1", {
      headers: { Upgrade: "websocket", Authorization: `Bearer flo_cn_${forged}_${secret}` },
    });
    expect(res.status).toBe(404);
    const admin = await call("/v1/admin/block", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.ADMIN_TOKEN}`, ...JSON_CT },
      body: JSON.stringify({ store_id: forged, blocked: true }),
    });
    expect(admin.status).toBe(404);
    expect((await listDurableObjectIds(env.STORE_ROOM)).length).toBe(before);
  });
});
