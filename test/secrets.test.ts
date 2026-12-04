// The server must never hold P, `k=`, K_dev, the ECDH secret Z, private keys, device-token secrets or
// report plaintext: not in the Durable Object's SQLite, not in D1, not in logs.
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { doSql } from "./helpers.ts";
import { Phone, TestPos } from "./ref/harness.ts";

const MARKER = "MARKER-REPORT-NUMBER-4711";

async function dumpDo(storeId: string): Promise<string> {
  const tables = await doSql(storeId, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '_cf_%'");
  let out = "";
  for (const { name } of tables) out += `\n## ${name}\n` + JSON.stringify(await doSql(storeId, `SELECT * FROM ${name}`));
  return out;
}

async function dumpD1(): Promise<string> {
  let out = "";
  for (const t of ["stores", "pairing_codes", "settings", "enroll_counts"]) {
    out += `\n## ${t}\n` + JSON.stringify((await env.DB.prepare(`SELECT * FROM ${t}`).all()).results);
  }
  return out;
}

describe("secrets and payloads never reach storage or logs", () => {
  const logged: string[] = [];
  const spies: Array<ReturnType<typeof vi.spyOn>> = [];
  beforeEach(() => {
    for (const level of ["log", "info", "warn", "error", "debug"] as const) {
      spies.push(vi.spyOn(console, level).mockImplementation((...a: unknown[]) => void logged.push(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" "))));
    }
  });
  afterEach(() => {
    for (const s of spies) s.mockRestore();
    spies.length = 0;
  });

  it("QR and manual pairing plus reports leave no secret behind", async () => {
    const pos = await TestPos.start();
    pos.result = { report_contract_version: 1, basis: "daily-sales-export", note: MARKER };

    // Route A (QR): P travels only in `k=`.
    const q = await pos.openPairing();
    const kParam = new URL(q.qr.replace("flo://", "https://x/")).searchParams.get("k")!;
    const phoneA = new Phone();
    const a = await phoneA.pairByQr(q.qr);
    expect(await phoneA.reportDecrypted(a, { view: "sales" })).toMatchObject({ result: { note: MARKER } });

    // Route B (manual): ECDH, Z, private keys, attempt secret.
    const { code } = await pos.openPairing();
    const phoneB = new Phone();
    const m = await phoneB.startManual(code);
    await pos.waitSas();
    await pos.decide(true);
    const b = await m.finish();
    expect(await phoneB.reportDecrypted(b, { view: "hourly", date: "2026-12-04" })).toMatchObject({ result: { note: MARKER } });

    const tokenSecrets = [a.token.split("_").slice(4).join("_"), b.token.split("_").slice(4).join("_"), m.claim.attempt_secret];
    const secrets = [
      kParam,
      ...pos.crypto.secrets,
      ...m.ref.secrets,
      ...tokenSecrets,
      MARKER,
    ];
    expect(new Set(secrets).size).toBeGreaterThan(10); // K_dev x2, P, Z, W, private keys, tokens, marker, in several encodings

    const store = (await dumpDo(pos.storeId)) + (await dumpD1());
    const logs = logged.join("\n");
    for (const s of secrets) {
      expect(s.length).toBeGreaterThan(10);
      expect(store, `storage contains ${s.slice(0, 6)}...`).not.toContain(s);
      expect(logs, `logs contain ${s.slice(0, 6)}...`).not.toContain(s);
    }
    // Control: the dump does see what the server legitimately holds (so a leak could not hide from it).
    expect(store).toContain(a.deviceId);
    expect(store).toContain(pos.storeId);
    // The report bytes themselves are not stored either (the marker is inside the ciphertext).
    expect(store).not.toContain("1234");
    pos.close();
  });
});
