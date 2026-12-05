// Mock phone (the RevFlo side) for manual testing against `wrangler dev`. Needs Node 22.18+.
//
//   node scripts/mock-phone.mjs pair-qr "flo://pair?s=...&p=...&k=...&h=..."   scan a QR (quote it)
//   node scripts/mock-phone.mjs pair-code 7K3M9Q2X                              manual code: shows the number to compare
//   node scripts/mock-phone.mjs summary
//   node scripts/mock-phone.mjs report sales --date 2026-12-04 [--limit 10]     decrypts and prints the report
//   node scripts/mock-phone.mjs unpair
//
//   --url http://localhost:8787   server (default). It must be the same URL the mock POS uses.
//   --name "My Phone"             device name shown on the POS
//
// The paired store (token and key) is saved in .mock-phone.json (gitignored); the last pairing is used.
import { readFileSync, writeFileSync } from "node:fs";
import { fromHex, normalizeCode, toHex } from "../shared/transcript.ts";
import { RefPhone, decryptReport, newRid, parseQr, unwrapQr } from "../test/ref/phone.ts";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const positional = args.filter((a, i) => !a.startsWith("--") && !(i > 0 && args[i - 1].startsWith("--")));
const [cmd, arg1] = positional;

const base = opt("url", "http://localhost:8787").replace(/\/$/, "");
const host = new URL(base).host.toLowerCase();
const name = opt("name", "Mock Phone");
const platform = "android";
const STATE_FILE = ".mock-phone.json";

const load = () => {
  try {
    return JSON.parse(readFileSync(STATE_FILE, "utf8"));
  } catch {
    return {};
  }
};
const ident = { device_name: name, platform, app_version: "0.0.0-mock" };

async function api(path, { method = "GET", body, token, headers = {} } = {}) {
  // The app never follows redirects with a credential.
  const res = await fetch(`${base}/api${path}`, {
    method,
    redirect: "error",
    headers: { "X-Flo-Proto": "1", "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // not JSON
  }
  return { status: res.status, json, text };
}
const fail = (what, r) => {
  console.error(`${what} failed: ${r.status} ${r.json?.error?.code ?? ""} ${r.json?.error?.message ?? r.text}`);
  process.exit(1);
};
const save = (p) => writeFileSync(STATE_FILE, JSON.stringify({ base, ...p }, null, 2));

if (cmd === "pair-qr") {
  const qr = parseQr(arg1 ?? "");
  if (!qr) fail("QR", { status: 0, text: "not a flo://pair?s=&p=&k=&h= link" });
  if (qr.h !== host) console.log(`Note: this QR is for host ${qr.h}; talking to ${host} as you asked.`);
  const r = await api("/pairing/redeem", { method: "POST", body: { store_id: qr.s, p: qr.p, ...ident } });
  if (r.status !== 200) fail("redeem", r);
  let kDev;
  try {
    kDev = await unwrapQr(qr.s, qr.k, r.json.wrapped_key, r.json.key_id);
  } catch (e) {
    await api(`/stores/${qr.s}/device`, { method: "DELETE", token: r.json.device_token }).catch(() => undefined);
    fail("unwrap", { status: 0, text: e.message });
  }
  const deviceId = r.json.device_token.split("_")[3];
  save({ storeId: qr.s, deviceId, token: r.json.device_token, keyId: r.json.key_id, kDev: toHex(kDev) });
  console.log(`paired with ${r.json.store.name || qr.s} as device ${deviceId} (generation ${r.json.generation})`);
} else if (cmd === "pair-code") {
  const code = normalizeCode(arg1 ?? "");
  if (!code) fail("code", { status: 0, text: "expected an 8-character pairing code" });
  const claim = await api("/pairing/claim", { method: "POST", body: { code: arg1, ...ident } });
  if (claim.status !== 200) fail("claim", claim);
  const c = claim.json;
  const phone = new RefPhone(host, name, platform);
  const { pka, na } = await phone.afterClaim(c.store.id, code, { attemptId: c.attempt_id, attemptSecret: c.attempt_secret, deviceId: c.device_id, commitHex: c.commit });
  const rv = await api("/pairing/reveal", { method: "POST", body: { attempt_id: c.attempt_id, attempt_secret: c.attempt_secret, pka, na } });
  if (rv.status !== 200) fail("reveal", rv);
  const sas = await phone.onReveal(rv.json.pkb, rv.json.nb).catch((e) => {
    console.error(`${e.message}: the server or something between us tampered with the pairing. Stop.`);
    process.exit(2);
  });
  console.log(`\n  NUMBER: ${sas}\n  The POS shows its own number. Tap Approve there ONLY if they match.\n  Waiting for the owner...`);
  for (let i = 0; i < 5; i++) {
    const f = await api("/pairing/finish", { method: "POST", body: { attempt_id: c.attempt_id, attempt_secret: c.attempt_secret } });
    if (f.status === 408 && !f.json?.error?.final) continue;
    if (f.status !== 200) fail("finish", f);
    let kDev;
    try {
      kDev = await phone.unwrap(f.json.wrapped_key, f.json.key_id);
    } catch (e) {
      await api(`/stores/${c.store.id}/device`, { method: "DELETE", token: f.json.device_token }).catch(() => undefined);
      fail("unwrap", { status: 0, text: e.message });
    }
    save({ storeId: c.store.id, deviceId: c.device_id, token: f.json.device_token, keyId: f.json.key_id, kDev: toHex(kDev) });
    console.log(`paired with ${f.json.store.name || c.store.id} as device ${c.device_id} (generation ${f.json.generation})`);
    process.exit(0);
  }
  fail("finish", { status: 408, text: "no decision from the owner" });
} else if (cmd === "summary" || cmd === "report" || cmd === "unpair") {
  const s = load();
  if (!s.token) fail("state", { status: 0, text: "not paired yet" });
  if (s.base !== base) console.log(`Note: saved pairing is for ${s.base}`);
  if (cmd === "summary") {
    const r = await api(`/stores/${s.storeId}/summary`, { token: s.token });
    console.log(r.status, JSON.stringify(r.json, null, 2));
  } else if (cmd === "unpair") {
    const r = await api(`/stores/${s.storeId}/device`, { method: "DELETE", token: s.token });
    console.log(r.status, r.text);
  } else {
    const query = { view: arg1 ?? "dashboard" };
    for (const k of ["date", "range", "from", "to", "group_by", "sort_by", "limit"]) if (opt(k)) query[k] = opt(k);
    const rid = newRid();
    const r = await api(`/stores/${s.storeId}/live/report?${new URLSearchParams(query)}`, { token: s.token, headers: { "X-Flo-Rid": rid } });
    if (r.status !== 200) fail("report", r);
    const body = await decryptReport(fromHex(s.kDev), { storeId: s.storeId, deviceId: s.deviceId, keyId: s.keyId, rid, query }, r.json);
    console.log(JSON.stringify(body, null, 2));
  }
} else {
  console.log("usage: mock-phone.mjs pair-qr <flo://...> | pair-code <CODE> | summary | report <view> [--date ..] | unpair   [--url http://localhost:8787]");
}
