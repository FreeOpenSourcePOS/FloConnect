// Regenerates shared/test-vectors.json from FIXED inputs, using Node crypto only
// (independent of shared/transcript.ts, which the tests then check against the file).
// The keys and secrets below are public test values. Run: node scripts/gen-vectors.mjs
import { createCipheriv, createECDH, createHash, hkdfSync } from "node:crypto";
import { writeFileSync } from "node:fs";

const sha = (...parts) => createHash("sha256").update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const lp = (x) => {
  const b = Buffer.from(x);
  const h = Buffer.alloc(4);
  h.writeUInt32BE(b.length);
  return Buffer.concat([h, b]);
};
const b64u = (b) => Buffer.from(b).toString("base64url");
const hex = (b) => Buffer.from(b).toString("hex");
const seq = (start, n) => Buffer.from(Array.from({ length: n }, (_, i) => (start + i) & 0xff));
const pct = (s) =>
  [...Buffer.from(s)].map((b) => (/[A-Za-z0-9\-._~]/.test(String.fromCharCode(b)) ? String.fromCharCode(b) : "%" + b.toString(16).toUpperCase().padStart(2, "0"))).join("");
const KEYS = ["date", "from", "group_by", "limit", "range", "sort_by", "to", "view"];
const canon = (q) =>
  KEYS.filter((k) => q[k] !== undefined && q[k] !== null && q[k] !== "")
    .map((k) => `${k}=${pct(String(typeof q[k] === "string" && k === "limit" && /^[0-9]+$/.test(q[k]) ? Number(q[k]) : q[k]))}`)
    .join("&");
const gcm = (key, nonce, plaintext, aad) => {
  const c = createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
};

// ---- canonical query ----
const queries = [
  { in: { view: "dashboard" } },
  { in: { view: "sales", date: "2026-12-04" } },
  { in: { view: "items", from: "2026-11-01", to: "2026-11-30", group_by: "category", sort_by: "revenue", limit: 25 } },
  { in: { limit: "007", view: "items", range: "last_7_days", extra: "ignored", date: "" } },
  { in: { view: "sales", group_by: "café & bar/ +x", date: null } },
  { in: {} },
].map((q) => {
  const canonical = canon(q.in);
  return { in: q.in, canonical, hash_hex: hex(sha(canonical)) };
});

// ---- manual pairing ----
const P = {
  proto: 1,
  host: "connect.flo.best",
  store_id: "0123456789abcdef01234567",
  device_id: "fedcba9876543210",
  code: "7K3M9Q2X",
  device_name: "Ana’s Phone",
  platform: "ios",
};
const skb = Buffer.alloc(32, 0x11);
const ska = Buffer.alloc(32, 0x22);
const ecb = createECDH("prime256v1");
ecb.setPrivateKey(skb);
const eca = createECDH("prime256v1");
eca.setPrivateKey(ska);
const pkb = ecb.getPublicKey();
const pka = eca.getPublicKey();
const na = seq(0x30, 16);
const nb = seq(0x50, 16);
const ctx = Buffer.concat([
  lp("floconnect-pair-v1"),
  lp(String(P.proto)),
  lp(P.host),
  lp(P.store_id),
  lp(P.device_id),
  lp(P.code),
  lp(P.device_name),
  lp(P.platform),
]);
const commit = sha(lp("fc-commit"), ctx, lp(pkb), lp(nb));
const T = sha(ctx, lp(pka), lp(pkb), lp(na), lp(nb));
const sasHash = sha("fc-sas", T);
const SAS = String(sasHash.readUInt32BE(0) % 1_000_000).padStart(6, "0");
const Z = ecb.computeSecret(pka);
const Z2 = eca.computeSecret(pkb);
if (!Z.equals(Z2)) throw new Error("ECDH mismatch");
const W = Buffer.from(hkdfSync("sha256", Z, T, "floconnect-wrap-v2", 32));
const kDev = seq(0x70, 32);
const kid = b64u(sha(kDev).subarray(0, 8));
const aadManual = Buffer.concat([lp("wrap2"), lp(P.store_id), lp(P.device_id), lp(kid)]);
const wrapNonceM = seq(0x90, 12);
const wrappedManual = Buffer.concat([wrapNonceM, gcm(W, wrapNonceM, kDev, aadManual)]);
const attemptSecret = b64u(seq(0xa0, 32));
const tokenSecret = b64u(sha("fc-token", lp(attemptSecret), lp(P.device_id)));

// ---- QR route ----
const pSecret = seq(0xb0, 32);
const salt = Buffer.concat([lp(P.store_id), lp(kid)]);
const Wq = Buffer.from(hkdfSync("sha256", pSecret, salt, "floconnect-wrap-v1", 32));
const aadQr = Buffer.concat([lp("wrap"), lp(P.store_id), lp(kid)]);
const wrapNonceQ = seq(0xc0, 12);
const wrappedQr = Buffer.concat([wrapNonceQ, gcm(Wq, wrapNonceQ, kDev, aadQr)]);

// ---- report ----
const rid = b64u(seq(0xd0, 16));
const rq = { view: "sales", date: "2026-12-04", limit: 10 };
const aadRep = Buffer.concat([lp("rep1"), lp(P.store_id), lp(P.device_id), lp(kid), lp(rid), lp(sha(canon(rq)))]);
const repNonce = seq(0xe0, 12);
const plaintext = JSON.stringify({ result: { report_contract_version: 1, basis: "daily-sales-export", generated_at: "2026-12-04T10:00:00.000Z", total: 1234.5 } });
const sealed = gcm(kDev, repNonce, Buffer.from(plaintext), aadRep);

const out = {
  version: 1,
  note: "Public test values only. Regenerate with scripts/gen-vectors.mjs. Binary fields: *_hex is hex, other binary is unpadded base64url.",
  code: {
    normalize: [
      { in: "7k3m-9q2x", out: "7K3M9Q2X" },
      { in: " o1Il 0000 ", out: "01110000" },
      { in: "7K3M9Q2", out: null },
      { in: "7K3M9Q2U", out: null },
    ],
  },
  query: queries,
  pairing: {
    ...P,
    skb_hex: hex(skb),
    ska_hex: hex(ska),
    pkb: b64u(pkb),
    pka: b64u(pka),
    na: b64u(na),
    nb: b64u(nb),
    ctx_hex: hex(ctx),
    commit_hex: hex(commit),
    t_hex: hex(T),
    sas: SAS,
    z_hex: hex(Z),
    w_hex: hex(W),
    k_dev_hex: hex(kDev),
    key_id: kid,
    wrap_aad_hex: hex(aadManual),
    wrap_nonce_hex: hex(wrapNonceM),
    wrapped_key: b64u(wrappedManual),
    attempt_secret: attemptSecret,
    token_secret: tokenSecret,
  },
  qr: {
    store_id: P.store_id,
    p_hex: hex(pSecret),
    k_dev_hex: hex(kDev),
    key_id: kid,
    salt_hex: hex(salt),
    w_hex: hex(Wq),
    aad_hex: hex(aadQr),
    wrapped_key: b64u(wrappedQr),
  },
  report: {
    store_id: P.store_id,
    device_id: P.device_id,
    key_id: kid,
    rid,
    query: rq,
    canonical_query: canon(rq),
    aad_hex: hex(aadRep),
    k_dev_hex: hex(kDev),
    nonce: b64u(repNonce),
    plaintext,
    ct: b64u(sealed),
  },
};
writeFileSync(new URL("../shared/test-vectors.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log("wrote shared/test-vectors.json, SAS", SAS);
