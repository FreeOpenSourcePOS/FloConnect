// Mock POS for manual testing against `wrangler dev`.
//
//   node scripts/mock-pos.mjs                       enrol, connect, ping every 30 s
//   node scripts/mock-pos.mjs --url http://localhost:8787 --proto 1
//   node scripts/mock-pos.mjs --credential flo_cn_...   reuse a saved credential
//   node scripts/mock-pos.mjs --silent              connect but never ping (half-open test)
//   node scripts/mock-pos.mjs --ping-ms 5000        faster ping for quick tests
//
// The credential is saved to .mock-pos.json (gitignored) so reruns reuse the store.
import { readFileSync, writeFileSync } from "node:fs";
import WebSocket from "ws";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const flag = (name) => args.includes(`--${name}`);

const base = opt("url", "http://localhost:8787").replace(/\/$/, "");
const proto = Number(opt("proto", "1"));
const pingMs = Number(opt("ping-ms", "30000"));
const STATE_FILE = ".mock-pos.json";
const STOP_MS = 60 * 60 * 1000;

function loadSaved() {
  try {
    return JSON.parse(readFileSync(STATE_FILE, "utf8"));
  } catch {
    return {};
  }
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

let credential = opt("credential") ?? loadSaved()[base];
if (!credential) {
  credential = await enroll();
  writeFileSync(STATE_FILE, JSON.stringify({ ...loadSaved(), [base]: credential }, null, 2));
}

let backoff = 2000;
let pingTimer;

function connect() {
  const wsUrl = `${base.replace(/^http/, "ws")}/v1/pos/connect?proto=${proto}`;
  const ws = new WebSocket(wsUrl, { headers: { Authorization: `Bearer ${credential}` } });

  ws.on("unexpected-response", (_req, res) => {
    let data = "";
    res.on("data", (c) => (data += c));
    res.on("end", () => {
      console.log(`upgrade refused: ${res.status ?? res.statusCode} ${data}`);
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
    ws.send(
      JSON.stringify({
        v: 1,
        id: "hello-1",
        type: "hello",
        payload: {
          proto,
          app: "flocafe",
          app_version: "0.0.0-mock",
          report_contract: [1],
          profile: { name: "Mock Cafe", currency: "USD", symbol: "$", locale: "en-US", timezone: "UTC", business_day_start: "04:00" },
        },
      }),
    );
    if (!flag("silent")) pingTimer = setInterval(() => ws.send("ping"), pingMs);
  });

  ws.on("message", (data) => {
    const text = data.toString();
    if (text === "pong") return console.log("pong");
    console.log("<-", text);
    const msg = JSON.parse(text);
    // Answer server requests with a canned payload so relay tests have something to read.
    if (msg.type && msg.type !== "reply" && msg.id) {
      ws.send(JSON.stringify({ v: 1, type: "reply", re: msg.id, ok: true, payload: { mock: true } }));
    }
  });

  ws.on("close", (code, reason) => {
    clearInterval(pingTimer);
    console.log(`closed ${code} ${reason}`);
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
