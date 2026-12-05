// Mock POS for manual testing against `wrangler dev`. Needs Node 22.18+ (it imports the TypeScript reference crypto).
//
//   node scripts/mock-pos.mjs                       enrol, connect, ping every 30 s, then take commands on stdin
//   node scripts/mock-pos.mjs --url http://localhost:8787 --proto 1
//   node scripts/mock-pos.mjs --credential flo_cn_...   reuse a saved credential
//   node scripts/mock-pos.mjs --silent              connect but never ping (half-open test)
//   node scripts/mock-pos.mjs --ping-ms 5000        faster ping for quick tests
//   node scripts/mock-pos.mjs --no-reports          never answer report.get (504 test)
//
// Commands (type one per line while it runs):
//   pair            open a pairing session: prints the 8-character code and the QR text (flo://pair?...&k=...)
//   pair-all        same, and revoke every paired phone first (new generation)
//   approve         approve the pending manual request (only if the phone shows the same number)
//   reject          reject it (burns the code)
//   devices         list paired phones
//   revoke <id>     revoke one phone;  revoke-all  revokes all
//   quit
//
// State (credential and device keys) is saved to .mock-pos.json (gitignored) so reruns reuse the store.
import { readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import WebSocket from "ws";
import { parseCredential } from "../shared/protocol.ts";
import { RefPos } from "../test/ref/pos.ts";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const flag = (name) => args.includes(`--${name}`);

const base = opt("url", "http://localhost:8787").replace(/\/$/, "");
const host = new URL(base).host.toLowerCase(); // what the phone also uses in the pairing transcript
const proto = Number(opt("proto", "1"));
const pingMs = Number(opt("ping-ms", "30000"));
const STATE_FILE = ".mock-pos.json";
const STOP_MS = 60 * 60 * 1000;

function loadAll() {
  try {
    return JSON.parse(readFileSync(STATE_FILE, "utf8"));
  } catch {
    return {};
  }
}
function loadSaved() {
  const v = loadAll()[base];
  return typeof v === "string" ? { credential: v } : (v ?? {});
}
function save(patch) {
  writeFileSync(STATE_FILE, JSON.stringify({ ...loadAll(), [base]: { ...loadSaved(), ...patch } }, null, 2));
}

async function enroll() {
  const res = await fetch(`${base}/v1/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proto, product: "flocafe", app_version: "0.0.0-mock", name: "Mock Cafe" }),
  });
  const body = await res.json();
  if (res.status === 426) throw new Error(`${body.error.message} (min ${body.error.min_version}). Not retrying.`);
  if (!res.ok) throw new Error(`enrol failed ${res.status}: ${JSON.stringify(body)}`);
  console.log("enrolled", body.store_id);
  return body.credential;
}

let credential = opt("credential") ?? loadSaved().credential;
if (!credential) {
  credential = await enroll();
  save({ credential });
}
const parsedCred = parseCredential(credential);
if (!parsedCred) {
  console.error("Invalid --credential format (expected flo_cn_<store_id>_<secret>)");
  process.exit(1);
}
const storeId = parsedCred.storeId;
const crypto2 = new RefPos(storeId, host, proto);
for (const [deviceId, k] of Object.entries(loadSaved().keys ?? {})) {
  crypto2.keys.set(deviceId, { kDev: new Uint8Array(Buffer.from(k.kDev, "hex")), keyId: k.keyId });
}
const persistKeys = () =>
  save({ keys: Object.fromEntries([...crypto2.keys].map(([id, k]) => [id, { kDev: Buffer.from(k.kDev).toString("hex"), keyId: k.keyId }])) });

let backoff = 2000;
let pingTimer;
let ws;
let code = "";
let attemptId = "";
let revealed = false;
let seq = 0;
const rpcs = new Map();

function rpc(type, payload) {
  const id = `m${++seq}`;
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      rpcs.delete(id);
      reject(new Error(`no reply to ${type}`));
    }, 20000);
    rpcs.set(id, {
      resolve: (r) => {
        clearTimeout(t);
        rpcs.delete(id);
        resolve(r);
      },
      reject: (err) => {
        clearTimeout(t);
        rpcs.delete(id);
        reject(err);
      },
    });
    ws.send(JSON.stringify({ v: 1, id, type, payload }));
  });
}
const reply = (id, payload) => ws.send(JSON.stringify({ v: 1, type: "reply", re: id, ok: true, payload }));
const replyErr = (id, code, status) => ws.send(JSON.stringify({ v: 1, type: "reply", re: id, ok: false, error: { code, message: code, status } }));

/** A small fake report in the shape of the real one (the real POS builds it from its database). */
function fakeResult(query) {
  return {
    report_contract_version: 1,
    basis: "daily-sales-export",
    meta: { generated_at: new Date().toISOString() },
    view: query.view,
    total: 1234.5,
    orders: 42,
  };
}

async function onServerRequest(msg) {
  const p = msg.payload;
  switch (msg.type) {
    case "pair.claim": {
      // The POS enforces its own limits (docs/protocol.md 5.2): open session only, one attempt at a
      // time (a prompt on screen is never replaced), 3 per code, a daily cap. A refusal is not shown.
      let commit;
      try {
        commit = await crypto2.onClaim({ attemptId: p.attempt_id, deviceId: p.device_id, deviceName: p.device_name, platform: p.platform });
      } catch (e) {
        console.log(`refused pair.claim: ${e.message}`);
        return replyErr(msg.id, "pair_unavailable", 409);
      }
      attemptId = p.attempt_id;
      revealed = false;
      console.log(`\nPairing request from "${p.device_name}" (${p.platform}). Waiting for the phone's number...`);
      return reply(msg.id, { commit });
    }
    case "pair.reveal": {
      if (p.attempt_id !== attemptId) return replyErr(msg.id, "pair_unavailable", 409);
      const r = await crypto2.onReveal(p.attempt_id, p.pka, p.na);
      revealed = true;
      console.log(`\n  NUMBER: ${r.sas}\n  Type "approve" only if the phone shows the same number, else "reject".`);
      return reply(msg.id, { pkb: r.pkb, nb: r.nb });
    }
    case "device.event": {
      console.log(`device ${p.kind}: ${p.device.name} (${p.device.device_id})`);
      if (p.kind === "paired") {
        try {
          crypto2.bindQrDevice(p.device.device_id, p.device.key_id);
        } catch {
          // manual route: the key was bound at approve
          crypto2.markDelivered(p.device.device_id);
        }
      } else crypto2.forget(p.device.device_id);
      persistKeys();
      return;
    }
    case "report.get": {
      if (flag("no-reports")) return; // let it time out
      try {
        const out = await crypto2.encryptReport(p, fakeResult(p.query));
        console.log(`report.get ${JSON.stringify(p.query)} -> encrypted for ${p.device_id}`);
        return reply(msg.id, out);
      } catch (e) {
        console.log("report.get failed:", e.message);
        return replyErr(msg.id, "no_key", 404);
      }
    }
    default:
      return replyErr(msg.id, "unknown_type", 400);
  }
}

async function command(line) {
  const [cmd, arg] = line.trim().split(/\s+/);
  try {
    if (cmd === "pair" || cmd === "pair-all") {
      const q = await crypto2.openQr();
      const r = await rpc("pair.open", { wrapped_key: q.wrappedKey, key_id: q.keyId, ...(cmd === "pair-all" ? { revoke_all: true } : {}) });
      if (!r.ok) return console.log("pair.open failed", JSON.stringify(r.error));
      code = r.payload.code;
      crypto2.sessionOpened(r.payload.code, r.payload.expires_at);
      attemptId = "";
      console.log(`\n  CODE: ${code}   (expires ${new Date(r.payload.expires_at).toLocaleTimeString()})\n  QR:   ${r.payload.qr}&k=${q.k}\n`);
    } else if (cmd === "approve" || cmd === "reject") {
      if (!attemptId || (cmd === "approve" && !revealed)) return console.log("nothing to decide yet");
      let r;
      if (cmd === "approve") {
        const w = await crypto2.approve(attemptId);
        r = await rpc("pair.decision", { attempt_id: attemptId, approve: true, wrapped_key: w.wrappedKey, key_id: w.keyId });
        persistKeys();
      } else {
        crypto2.reject(attemptId);
        r = await rpc("pair.decision", { attempt_id: attemptId, approve: false });
      }
      console.log(r.ok ? `${cmd}d` : `failed: ${JSON.stringify(r.error)}`);
      attemptId = "";
    } else if (cmd === "devices") {
      const r = await rpc("devices.list", {});
      if (r.ok && Array.isArray(r.payload?.devices) && crypto2.reconcileDevices(r.payload.devices)) persistKeys();
      console.log(r.ok ? r.payload.devices : r.error);
    } else if (cmd === "revoke" || cmd === "revoke-all") {
      const r = await rpc("device.revoke", cmd === "revoke-all" ? { all: true } : { device_id: arg });
      if (r.ok && cmd === "revoke-all") for (const id of [...crypto2.keys.keys()]) crypto2.forget(id);
      if (r.ok && arg) crypto2.forget(arg);
      persistKeys();
      console.log(r.ok ? r.payload : r.error);
    } else if (cmd === "quit") {
      process.exit(0);
    } else if (cmd) {
      console.log("commands: pair, pair-all, approve, reject, devices, revoke <id>, revoke-all, quit");
    }
  } catch (e) {
    console.log("error:", e.message);
  }
}

function connect() {
  const wsUrl = `${base.replace(/^http/, "ws")}/v1/pos/connect?proto=${proto}`;
  ws = new WebSocket(wsUrl, { headers: { Authorization: `Bearer ${credential}` } });

  ws.on("unexpected-response", (_req, res) => {
    let data = "";
    res.on("data", (c) => (data += c));
    res.on("end", () => {
      console.log(`upgrade refused: ${res.statusCode} ${data}`);
      if (res.statusCode === 426 || res.statusCode === 403) {
        console.log(`not reconnecting for ${STOP_MS / 60000} min`);
        return setTimeout(connect, STOP_MS);
      }
      const wait = Number(res.headers["retry-after"] ?? 0) * 1000;
      retry(wait);
    });
  });

  ws.on("open", () => {
    console.log("connected");
    backoff = 2000;
    rpc("hello", {
      proto,
      app: "flocafe",
      app_version: "0.0.0-mock",
      report_contract: [1],
      profile: { name: "Mock Cafe", currency: "USD", symbol: "$", locale: "en-US", timezone: "UTC", business_day_start: "04:00" },
    })
      .then((r) => {
        if (r.ok && Array.isArray(r.payload?.devices) && crypto2.reconcileDevices(r.payload.devices)) {
          persistKeys();
        }
        console.log("<-", JSON.stringify(r));
      })
      .catch((e) => console.log("hello failed:", e.message));
    if (!flag("silent")) pingTimer = setInterval(() => ws.send("ping"), pingMs);
  });

  ws.on("message", (data) => {
    const text = data.toString();
    if (text === "pong") return;
    const msg = JSON.parse(text);
    if (msg.type === "reply") {
      const entry = rpcs.get(msg.re);
      if (entry) return entry.resolve(msg);
      return console.log("<-", text);
    }
    onServerRequest(msg).catch((e) => {
      console.log("handler error:", e.message);
      replyErr(msg.id, "bad_request", 400);
    });
  });

  ws.on("close", (code, reason) => {
    clearInterval(pingTimer);
    console.log(`closed ${code} ${reason}`);
    for (const entry of [...rpcs.values()]) entry.reject(new Error(`socket closed (${code})`));
    crypto2.onSocketLost(); // an undecided attempt is over; the code's counters stay
    attemptId = "";
    if (code === 4429) {
      console.log("server said too many requests: not reconnecting for 1 min");
      return setTimeout(connect, 60_000);
    }
    if (code === 4426 || code === 4403) {
      console.log(`not reconnecting for ${STOP_MS / 60000} min`);
      return setTimeout(connect, STOP_MS);
    }
    retry(0);
  });
  ws.on("error", (e) => console.log("error", e.message));
}

function retry(minWait) {
  const jitter = Math.random() * backoff * 0.5;
  const wait = Math.max(minWait, backoff + jitter);
  backoff = Math.min(backoff * 2, 120_000);
  console.log(`reconnecting in ${Math.round(wait / 1000)} s`);
  setTimeout(connect, wait);
}

connect();
console.log('type "pair" to open a pairing session');
createInterface({ input: process.stdin }).on("line", command);
