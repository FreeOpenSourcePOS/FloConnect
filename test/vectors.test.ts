import { createDecipheriv, createECDH, hkdfSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import vectors from "../shared/test-vectors.json";
import {
  b64u,
  canonicalQuery,
  commitment,
  fromB64u,
  fromHex,
  keyId,
  normalizeCode,
  pairCtx,
  queryHash,
  reportAad,
  sas,
  toHex,
  transcriptHash,
  utf8,
  wrapAadManual,
  wrapAadQr,
  wrapSaltQr,
} from "../shared/transcript.ts";
import { decryptReport, unwrapQr } from "./ref/phone.ts";

const V = vectors;
const P = V.pairing;

describe("shared/transcript.ts against shared/test-vectors.json", () => {
  it("normalises codes", () => {
    for (const c of V.code.normalize) expect(normalizeCode(c.in)).toBe(c.out);
  });

  it("canonical query and its hash", async () => {
    for (const q of V.query) {
      expect(canonicalQuery(q.in)).toBe(q.canonical);
      expect(toHex(await queryHash(q.in))).toBe(q.hash_hex);
    }
    expect(canonicalQuery({ limit: 5, view: "x" })).toBe(canonicalQuery({ view: "x", limit: "5" }));
    expect(() => canonicalQuery({ limit: 1.5 })).toThrow();
  });

  it("ctx, commitment, T and SAS", async () => {
    const ctx = pairCtx({ proto: P.proto, host: P.host, storeId: P.store_id, deviceId: P.device_id, code: P.code, deviceName: P.device_name, platform: P.platform });
    expect(toHex(ctx)).toBe(P.ctx_hex);
    const pkb = fromB64u(P.pkb);
    const pka = fromB64u(P.pka);
    const na = fromB64u(P.na);
    const nb = fromB64u(P.nb);
    expect(toHex(await commitment(ctx, pkb, nb))).toBe(P.commit_hex);
    const t = await transcriptHash(ctx, pka, pkb, na, nb);
    expect(toHex(t)).toBe(P.t_hex);
    expect(await sas(t)).toBe(P.sas);
  });

  it("key_id, wrap AADs, report AAD; no token secret is derived from pairing values", async () => {
    // The device token secret is random and minted at delivery, so the vectors hold none.
    expect(Object.keys(P)).not.toContain("token_secret");
    expect(Object.keys(P)).not.toContain("attempt_secret");
    expect(await keyId(fromHex(P.k_dev_hex))).toBe(P.key_id);
    expect(toHex(wrapAadManual(P.store_id, P.device_id, P.key_id))).toBe(P.wrap_aad_hex);
    expect(toHex(wrapAadQr(V.qr.store_id, V.qr.key_id))).toBe(V.qr.aad_hex);
    expect(toHex(wrapSaltQr(V.qr.store_id, V.qr.key_id))).toBe(V.qr.salt_hex);
    expect(toHex(await reportAad(V.report.store_id, V.report.device_id, V.report.key_id, V.report.rid, V.report.query))).toBe(V.report.aad_hex);
  });
});

describe("independent Node crypto reproduces the vectors", () => {
  it("manual route: ECDH + HKDF + AES-GCM unwrap gives K_dev", () => {
    const ecb = createECDH("prime256v1");
    ecb.setPrivateKey(fromHex(P.skb_hex));
    const eca = createECDH("prime256v1");
    eca.setPrivateKey(fromHex(P.ska_hex));
    expect(b64u(ecb.getPublicKey())).toBe(P.pkb);
    expect(b64u(eca.getPublicKey())).toBe(P.pka);
    const z = eca.computeSecret(ecb.getPublicKey());
    expect(toHex(z)).toBe(P.z_hex);
    const w = Buffer.from(hkdfSync("sha256", z, fromHex(P.t_hex), "floconnect-wrap-v2", 32));
    expect(toHex(w)).toBe(P.w_hex);
    const raw = fromB64u(P.wrapped_key);
    const d = createDecipheriv("aes-256-gcm", w, raw.slice(0, 12));
    d.setAAD(fromHex(P.wrap_aad_hex));
    d.setAuthTag(raw.slice(raw.length - 16));
    expect(toHex(Buffer.concat([d.update(raw.slice(12, raw.length - 16)), d.final()]))).toBe(P.k_dev_hex);
  });

  it("QR route: the phone (WebCrypto) unwraps with P", async () => {
    const kDev = await unwrapQr(V.qr.store_id, b64u(fromHex(V.qr.p_hex)), V.qr.wrapped_key, V.qr.key_id);
    expect(toHex(kDev)).toBe(V.qr.k_dev_hex);
  });

  it("report: the phone decrypts the fixed ciphertext, and any changed input fails", async () => {
    const R = V.report;
    const ctx = { storeId: R.store_id, deviceId: R.device_id, keyId: R.key_id, rid: R.rid, query: R.query, now: Date.parse("2026-12-04T10:01:00.000Z") };
    const reply = { enc: 1, kid: R.key_id, n: R.nonce, ct: R.ct };
    const k = fromHex(R.k_dev_hex);
    expect(JSON.stringify(await decryptReport(k, ctx, reply))).toBe(R.plaintext);
    await expect(decryptReport(k, { ...ctx, rid: R.rid.replace(/.$/, "A") }, reply)).rejects.toThrow();
    await expect(decryptReport(k, { ...ctx, deviceId: "0000000000000000" }, reply)).rejects.toThrow();
    await expect(decryptReport(k, { ...ctx, storeId: "f".repeat(24) }, reply)).rejects.toThrow();
    await expect(decryptReport(k, { ...ctx, query: { ...R.query, limit: 11 } }, reply)).rejects.toThrow();
    await expect(decryptReport(k, { ...ctx, now: Date.parse("2026-12-04T10:06:00.000Z") }, reply)).rejects.toThrow(/old/);
    expect(utf8(R.canonical_query).length).toBeGreaterThan(0);
  });
});
