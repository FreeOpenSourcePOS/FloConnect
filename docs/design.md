# FloConnect — design (v1)

Status: implemented (v1), 2026-12-04. FloConnect is a Cloudflare-only bridge between Flo POS desktop apps (FloCafe first; FloRetail and FloSalon later) and outside clients (RevFlo first). FloAdmin stays telemetry-only and is not involved.

Ground rules (owner decisions): Cloudflare only (Workers, Durable Objects with WebSocket hibernation and SQLite, D1, R2, static assets), no Node adapter. No backward compatibility: a protocol version is sent and old peers are told to update. Lowest possible bill: no polling, no app-level heartbeats, no report data stored. FloAdmin is out of scope.

## 1. Scope

**v1:** (1) the POS enrols and keeps one outbound WebSocket open; (2) RevFlo pairs by scanning a QR the POS shows; (3) RevFlo asks for a report and the POS answers live, or the app gets "store offline"; (4) the owner can revoke a paired phone.

**Later (outline only):**
- **Online ordering:** moves out of FloCafe `gateway/` (menu snapshot/delta, `order.submit`, quote, assist, images; see `docs/reference/gateway-protocol.md`). Uses a per-store hostname `<name>-abcd.flo.best` (wildcard route) and R2 for photos. The wire envelope below is deliberately the same as the gateway's so the code ports.
- **Aggregators (Zomato, DoorDash):** a Worker verifies the platform's webhook signature and translates it to one Flo order format (ids and quantities only). The POS owns prices, tax and accept/reject. The DO relays `order.submit` and status back, and the platform's retries are made idempotent.
- **Payments:** the POS asks FloConnect to create a payment link or intent with a provider. FloConnect verifies the provider webhook and forwards `payment.result` to the POS. Card data never touches Flo.

## 2. Components

```
FloCafe (Electron) ──outbound WSS──┐
                                   ▼
RevFlo (Capacitor) ──HTTPS──► Worker "connect.flo.best" ──► StoreRoom Durable Object (one per store)
                                   │                          · POS socket (hibernating)
                                   │                          · SQLite: credential hash, devices, pairing, profile
                                   └──► D1 (directory, pairing-code lookup, admin)
```

- **Edge Worker** (default `connect.flo.best`, one custom domain, no per-POS hostname in v1; anyone may deploy their own, section 5): routing, shape checks, coarse per-IP limits (Workers Rate Limiting binding; section 7), protocol-version gate, CORS for the app. It never holds state.
- **StoreRoom DO** (name = signed `store_id`): the only stateful component. It holds the POS socket (hibernation API), device tokens and revocation, pairing secrets, the cached store profile, per-store throttles, and pending request promises.
- **D1:** a small directory only (section 6). It is never read on the report path.
- **Static assets:** a tiny landing/status page. **R2:** unused in v1 (online-ordering images later).
- Repo layout: `src/worker.ts`, `src/store-room.ts`, `shared/protocol.ts` (published to POS and RevFlo as a copied file or a package), `migrations/`, `wrangler.toml`, tests with vitest and `@cloudflare/vitest-plugin`.

## 3. Wire protocol

**Versioning.** One integer `proto` (starts at 1). Config `MIN_POS_PROTO` and `MIN_APP_PROTO` live in Worker env. Unknown fields are ignored. A change old peers cannot ignore raises `proto`, and the previous version is dropped after a grace period the owner chooses. Rejections are explicit:
- HTTP `426` with `{ "error": { "code": "pos_update_required" | "app_update_required", "message": "Please update FloCafe", "min_version": "x.y.z" } }`. RevFlo already maps both codes (`www/js/api.js:753-754`).
- WebSocket upgrade `426`, or close code `4426` after upgrade. The POS must then stop reconnecting for at least 1 hour (saves cost) and show the message.

**POS socket.** `GET /v1/pos/connect?proto=1` with `Authorization: Bearer flo_cn_<store_id>_<secret>`, upgraded to WSS. The envelope is the same as the existing gateway: `{ v:1, id, type, payload }` requests and `{ v:1, type:"reply", re:id, ok, payload | error:{code,message,status} }` replies. Text JSON, at most 1 MiB per frame. One socket per store, and a newer connection replaces the older one (close `4000 replaced`).

| Direction | Type | Payload / reply |
| --- | --- | --- |
| POS→DO | `hello` | `{ proto, app, app_version, report_contract:[1], profile:{ name, currency, symbol, locale, timezone, business_day_start } }` → `{ server_time, min_proto, devices:[...] }` |
| POS→DO | `pair.open` | `{ revoke_all?:bool, wrapped_key, key_id }` → `{ code, qr, expires_at }` (QR and 8-character code, section 5). Replaces any open session. |
| DO→POS | `pair.claim` | `{ attempt_id, device_id, device_name, platform }` → `{ commit }` (POS makes its ephemeral key and nonce; section 5) |
| DO→POS | `pair.reveal` | `{ attempt_id, pka, na }` → `{ pkb, nb }` (accepted once per attempt; POS then shows the 6-digit number with Approve / Reject) |
| POS→DO | `pair.decision` | `{ attempt_id, approve:bool, wrapped_key?, key_id? }` → `{ ok }` |
| POS→DO | `devices.list` / `device.revoke` | `{}` / `{ device_id }` or `{ all:true }` → `{ devices:[{device_id,name,platform,key_id,created_at,last_used_day}] }` / `{ revoked:n }` |
| DO→POS | `report.get` | `{ rid, device_id, query:{ view, date?, range?, from?, to?, group_by?, sort_by?, limit? } }` (query in clear). Reply `{ enc:1, kid, n, ct }`: `ct` is the AES-GCM encryption of the existing `{ result:{…, report_contract_version:1, basis:"daily-sales-export"} }` (section 8). Errors stay in clear. Reply at most 1 MiB (about 700 KB of report after base64). |
| DO→POS | `device.event` | `{ kind:"paired"\|"revoked", device }` (fire-and-forget; reconcile via `hello` reply `devices` / `devices.list` on reconnect, `protocol.md` section 3) |

Reply timeout is 15 s (`pos_timeout`, 504), the same as the gateway. Report requests are idempotent reads, so the phone may retry. At most 4 in-flight report requests per store; excess gets `429 busy` (pairing steps are exempt).

**Liveness without chatter (one mechanism).** Verified: `getWebSocketAutoResponseTimestamp()` returns only the last time the socket sent an *auto-response* (the text pair), so it does not move on protocol-level ping frames (which the runtime answers itself). Therefore the POS sends **only the text message `"ping"` every 30 s** (no protocol pings), and the DO calls `setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping","pong"))`. This does not wake the DO or accrue duration. Offline = `webSocketClose` seen, or the timestamp is older than 75 s (2.5 intervals) at request time. The POS reconnects with jittered backoff (2 s to 2 min). No alarms or timers run server-side.
**Half-open sockets** (POS power cut or network drop, no FIN): for up to 75 s the timestamp still looks fresh, so a request is forwarded and times out at 15 s (`504 pos_timeout`). On a timeout the DO closes the socket (`4408`) and reports `store_offline` until a new `hello`. Report requests are idempotent, so the phone retry then gets an immediate `503`. Cloudflare's idle-timeout number (commonly reported as 100 s) is not stated in its docs, so 30 s keeps well clear of it.

**Phone HTTP API** (paths as today's relay where possible; base is the store's server origin, default `https://connect.flo.best/api`). Every request carries `X-Flo-Proto: 1` and `Authorization: Bearer flo_dv_<store>_<device>_<secret>`, except the pairing calls.

| Request | Answer |
| --- | --- |
| `POST /api/pairing/redeem` (QR) `{ store_id, p, device_name, platform, app_version }` | `{ device_token, store, generation, key_id, wrapped_key }`. Never carries key material. |
| `POST /api/pairing/claim` (manual) `{ code, device_name, platform, app_version }` | `{ attempt_id, attempt_secret, device_id, store:{id,name}, commit, deadline }` or uniform `404 pair_unavailable` |
| `POST /api/pairing/reveal` `{ attempt_id, attempt_secret, pka, na }` | `{ pkb, nb }`, or an error. The phone verifies `commit`, then shows the number. |
| `POST /api/pairing/finish` `{ attempt_id, attempt_secret }` | Long poll (25 s, retry up to 5 times) until the POS decides: `{ device_token, store, generation, key_id, wrapped_key }`, `409 pair_rejected`, or `408 pair_timeout`. |
| `GET /api/stores/{id}/summary` | profile and `{ connection: "relay_connected" \| "store_offline" }`. Answered by the DO alone and never wakes the POS. |
| `GET /api/stores/{id}/live/report?…` | `report.get` result, or `503 store_offline`, `504 pos_timeout`, `401 device_revoked` |
| `DELETE /api/stores/{id}/device` | phone unpairs itself |

## 4. Enrolment

1. FloCafe calls `POST /v1/enroll { proto, product:"flocafe", app_version, name }` (per-IP limit, section 7).
2. The Worker mints `store_id = <16 hex random><8 hex MAC>`, where the MAC is an HMAC of the random part under a Worker secret. The Worker verifies the MAC statelessly on every request before touching a DO, so scanners cannot create DOs by guessing ids.
3. The DO stores `sha256(secret)`. The reply is `201 { store_id, credential:"flo_cn_<store_id>_<43 base64url>" }`, shown once. D1 gets a `stores` row.
4. FloCafe stores the credential with Electron `safeStorage` (the same pattern as `main/services/gateway/credential.ts`). Re-enrolling makes a new store. Lost credential recovery is by re-enrolling and re-pairing phones (acceptable in v1).

## 5. Pairing, auth, revocation

`pair.open` creates one **session** per store (a new one replaces the old and aborts any attempt): a QR secret `p`, an 8-character **code** (Crockford base32, 40 random bits, DO-generated, retried on a D1 collision), TTL 5 minutes, single use. Whichever route completes (or the owner rejects) burns both. The POS has already generated `K_dev` (32 bytes) and sends `wrapped_key` for the QR route; for the manual route it wraps after approval.

**Route A: QR (one scan).** `flo://pair?s=<store_id>&p=<128-bit secret>&k=<P, 256-bit base64url>&h=<host>`. `p` goes to the server; `k` never does. The phone sends `(store_id, p)` to `redeem`; the DO issues the token and returns `wrapped_key` (AES-GCM under `HKDF(P, salt = store_id ‖ key_id, info = "floconnect-wrap-v1")`, section 8). Showing the QR on the POS screen is the approval: it is a 128-bit secret that needs line of sight.

**Route B: manual code with numeric comparison. No token, key or device row exists until the owner approves on the POS.** Platform crypto only: ECDH P-256, HKDF, SHA-256, AES-GCM (Node `crypto`, WebCrypto). `lp(x)` = 4-byte big-endian length ‖ x.
1. **Claim.** The owner types the code in RevFlo. The Worker looks up `hash(code)` in D1 (a miss, expired, used, burned or busy session all return the same `404 pair_unavailable`). The DO accepts the claim only if the session is open and has **no active attempt**, then mints `attempt_id`, `attempt_secret` (stored hashed), `device_id` and a 120 s deadline, and sends `pair.claim` to the POS. The POS makes an ephemeral key `(skb, pkb)` and a 16-byte nonce `Nb`, and returns the **commitment** `C = SHA-256(lp("fc-commit") ‖ ctx ‖ lp(pkb) ‖ lp(Nb))`, where `ctx = lp("floconnect-pair-v1") ‖ lp(proto) ‖ lp(host) ‖ lp(store_id) ‖ lp(device_id) ‖ lp(code) ‖ lp(device_name) ‖ lp(platform)`. `host` is each side's own configured server host. The POS shows "Pairing request from <name>" (no number yet).
2. **Reveal.** The phone sends its ephemeral `pka` and 16-byte `Na` in clear. The DO forwards them to the POS, which accepts **only the first** `(pka, Na)` per attempt and replies `(pkb, Nb)`. The phone checks `C`; a mismatch aborts (`commit_mismatch`).
3. **Compare.** Both compute `T = SHA-256(ctx ‖ lp(pka) ‖ lp(pkb) ‖ lp(Na) ‖ lp(Nb))` and `SAS = u32be(SHA-256("fc-sas" ‖ T)[0..4]) mod 10^6`, shown as 6 digits. The owner taps **Approve on the POS only if both numbers match**, else Reject.
4. **Approve.** The POS computes `Z = ECDH(skb, pka)`, `W = HKDF-SHA256(ikm = Z, salt = T, info = "floconnect-wrap-v2")`, `wrapped_key = nonce ‖ AES-GCM(W, K_dev, aad = "wrap2" ‖ store_id ‖ device_id ‖ key_id)`, and sends `pair.decision`. Only now does the DO create the device row (with no usable token); the phone's `finish` mints a random token secret at delivery, stores its hash, and returns the token once. The secret is not derived from `attempt_secret`, which crosses the wire several times. The phone derives `W` from `ECDH(ska, pkb)` and unwraps; on failure it unpairs itself. The POS binds `K_dev` to `device_id`. If the token is not delivered by the deadline, the DO deletes the row and the POS drops that `K_dev`. Ephemeral private keys are discarded.

**Why a MITM relay cannot pick matching numbers.** The POS commits to `(pkb, Nb)` before it sees `(pka, Na)` and reveals once. A relay between them must give the phone a commitment before it learns `Na`, and give the POS its own `pka'` before it learns `Nb`. Both numbers then depend on values it could not choose, so grinding is impossible: each attempt matches with probability 10^-6 and is visible to the owner. **This only holds if the number of attempts is bounded, and the relay is the server, so the POS enforces the bound itself** (normative, protocol.md 5.2): `pair.claim` only while the POS's own `pair.open` session is live, one outstanding attempt (a prompt on screen is never replaced), 3 attempts per code counted on the POS (a reconnect does not reset it), and at most 20 claims per day over all codes. The server's own limits are for cost and fairness, not for this security argument. `ctx` binds protocol, server host, store, device, code, device name and platform, and `T` adds both public keys and nonces, so changing any of them (including a relay on another host) changes the number. `Z` is unknown to the relay, so it cannot unwrap `K_dev`.

**Timeouts.** Code TTL 5 min (claims accepted until then). Attempt deadline 120 s from claim, covering reveal, comparison and Approve; each relayed POS step times out at 15 s. POS socket loss or no decision ends the attempt and frees the code (valid until its TTL). At most 3 attempts per code, then it is burned (the POS counts too). An approved attempt whose phone has not collected the bundle blocks new claims until it is collected, expires, is revoked, or the store is blocked (on expiry the device row is deleted and the POS gets `device.event revoked`; `protocol.md` section 5.2). Approve and Reject end the session; Reject burns the code and the POS shows a fresh one. `finish` long polls are bounded by the deadline.

**Concurrent attempts and a squatter.** One active attempt per session; a second claim gets `pair_unavailable` until the first ends. A squatter who knows the code can claim first: the owner's phone then gets "code not valid, ask for a new one", and the POS prompt shows a name and number the owner cannot match with any phone in hand, so they tap Reject (burns the code, shows a new one) or wait 120 s. A squatter can do this at most 3 times per code, and only after guessing or seeing the code. The code is addressing, not a secret (the relay sees it); security comes from step 3.

**Real guess odds, and what a hit yields.** The code space is 2^40 = 1.1e12. With L live codes, one guess hits with probability L / 2^40. Edge limits are per IP (section 7: about 1 request/s per IP, so about 86,400 guesses/day per IP). With L = 100: one IP about 8e-6 per day; 1,000 IPs about 8e-3 per day. There is **no global failed-attempt cap and no cross-user counter**, so nobody can block other users' pairing; an attacker only exhausts their own IPs. A hit yields **only an approval prompt on one POS**: no token, no key. To get more, the attacker must also win the 1-in-10^6 number match or get the owner to approve a mismatching number.

**Server URL (self-hosting).** Both apps have an "Advanced" section with a **Server URL** field, prefilled `https://connect.flo.best`. Rules: `https` only, a bare origin (no userinfo, path, query or fragment; no IP literals, `localhost`, single-label or trailing-dot hosts — trailing-dot rejection is enforced in `shared/server-url.ts` and pending client rollout to FloCafe and RevFlo), normalised and shown back. Without a QR, the manual code uses the field's URL. The QR carries `h=<host>` (host only; https implied). **RevFlo:** if `h` equals the default host or the host in the user's own field it proceeds; otherwise it shows "This store uses a custom server: <host>" and asks to confirm before any request. Each paired store is saved as `{ store_id, origin, token, K_dev }`; every request for that store goes only to its stored origin: the token is never sent elsewhere, redirects are not followed, and later edits to the field affect new pairings only. **FloCafe:** the enrolment credential is bound to the origin that minted it, so changing the URL means re-enrolling (the POS warns that paired phones must re-pair). A relay at a host other than the POS's configured one also changes `ctx`, so the numbers differ. Self-hosters deploy their own Worker with their own MAC secret.

**Auth, revocation, block.**
- **Auth per request:** the Worker checks the token shape, then the DO compares the hash against its SQLite `devices` row (in-process, no D1). Tokens are opaque and not JWTs, so revocation is immediate with no expiry or refresh traffic. At most 10 active devices per store.
- **Revoke:** from the POS (`device.revoke`, or `pair.open{revoke_all}`) the DO sets `revoked_at`, so the next request returns `401 device_revoked`, and the POS **deletes that device's `K_dev`**, so it will not encrypt for it even if the server misbehaves. Each device has its own key, so revoking one needs no re-keying of the others. Reports the phone already received stay readable to it. RevFlo purges its key and token on 401. The phone can also self-unpair.
- **Store block (operator):** an admin endpoint sets `blocked` in the DO, which closes the socket with `4403`.

## 6. Storage schema

**DO SQLite (per store)**
```sql
meta(k TEXT PRIMARY KEY, v TEXT);           -- store_id, cred_hash, product, name, proto, app_version, generation, blocked, created_at, host, last_connect_ms, ban_until, claim_win, claim_n
profile(id INTEGER PRIMARY KEY CHECK(id=1), json TEXT, updated_at INTEGER); -- name, currency, symbol, locale, timezone, business_day_start
devices(device_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, name TEXT, platform TEXT,
        app_version TEXT, key_id TEXT, created_at INTEGER, last_used_day TEXT, revoked_at INTEGER);
pairing(id INTEGER PRIMARY KEY CHECK(id=1), code_hash TEXT, qr_secret_hash TEXT, qr_wrapped_key TEXT, key_id TEXT,
        attempts INTEGER, expires_at INTEGER);      -- one session; wrapped keys are ciphertext only
attempt(id INTEGER PRIMARY KEY CHECK(id=1), attempt_id TEXT, secret_hash TEXT, device_id TEXT, device_name TEXT, platform TEXT,
        app_version TEXT, commit_hex TEXT, state TEXT, deadline INTEGER, wrapped_key TEXT, key_id TEXT); -- one active attempt; ephemeral keys and nonces are not stored
audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT, device_id TEXT);  -- capped to 100 rows
```
`last_used_day` is written at most once per day per device, which limits row writes. The socket's `serializeAttachment` holds `{proto, connected_at, hello, dead}`.

**D1 (global directory)**
```sql
stores(store_id TEXT PRIMARY KEY, product TEXT, created_at INTEGER, last_connect_at INTEGER,
       app_version TEXT, status TEXT DEFAULT 'active');          -- written on enrol and once per connect
pairing_codes(code_hash TEXT PRIMARY KEY, store_id TEXT NOT NULL, expires_at INTEGER); -- lazily purged; the hash only keeps codes out of logs
CREATE INDEX idx_codes_exp ON pairing_codes(expires_at);   -- no counters or global abuse state
```
No report, order or customer data is stored anywhere. Report bytes exist only in DO memory while being forwarded.

## 7. Rate limits and abuse

**Layers** (checked on developers.cloudflare.com, 2026-12-04):
1. **Cloudflare automatic DDoS protection:** on by default, "standard, unmetered" for layers 3-7 on all plans including Free ([DDoS](https://developers.cloudflare.com/ddos-protection/)). Whether mitigated traffic bills as Workers requests is not stated (unverified).
2. **One WAF rate limiting rule on the pairing path.** On the Free zone plan ([overview](https://developers.cloudflare.com/waf/rate-limiting-rules/), [parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/), [request rate](https://developers.cloudflare.com/waf/rate-limiting-rules/request-rate/)): **1 rule**; expression fields **Path and Verified Bot only**; counting by **IP only**; period **10 s only**; mitigation timeout **10 s only**; block status 400-499 (default 429). Counts are per data centre and approximate (a delay of "up to a few seconds"). Our rule: path starts with `/api/pairing/`, **10 requests per 10 s per IP**, block 10 s. It is the only rule, so nothing else can use the WAF. It exists only for hostnames in our zone: a self-hoster on `workers.dev` relies on layers 1 and 3.
3. **Workers Rate Limiting binding** for everything else ([docs](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)): period must be **10 or 60 s**; limits apply **separately in each Cloudflare location**; counts are eventually consistent and can be exceeded while they update. So it is a coarse brake, not a global limit (an attacker spread over locations gets more). Keys are any string; the docs advise against IP keys, but IP is the only key before auth, so we accept the weaker guarantee. IPv6 addresses are normalized to `/64` (IPv4-mapped IPv6 keeps its IPv4) so a single subnet cannot rotate host bits. Needs Wrangler 4.36+; not shown in the dashboard. **Exact limits live in the StoreRoom DO.**
4. **Billing of blocked requests:** Workers pricing says only requests that hit a Worker count ([pricing](https://developers.cloudflare.com/workers/platform/pricing/)), so WAF-blocked requests should not invoke or bill the Worker. This is an inference, **unverified** against a WAF-specific source. Requests that pass the WAF and are rejected by the binding **do** run the Worker and are billed. Whether `limit()` calls cost extra is **unverified**.

| Surface | Limit |
| --- | --- |
| `/api/pairing/*` (edge) | WAF: 10 per 10 s per IP, 10 s block. Plus binding on `claim`: 5 per 60 s per IP |
| Pairing in the DO | one active attempt, 3 attempts per code, 10 claims per hour per store, 120 s attempt deadline. **No global cap, no cross-user state.** Guess odds in section 5 |
| `POST /v1/enroll` | binding: 3 per 60 s per IP; a global cap of 500 new stores per day (default; config in D1, changeable without a code change and reversible later; the one remaining global cap, open question 2). A capped enrolment gets a clear error: the POS retries later and shows a clear message, and the owner is alerted when the cap is hit; optional operator token to lift it |
| Report requests | 30 per minute per device and 120 per minute per store, 4 in flight (DO memory counters) |
| Invalid or unknown tokens | binding: 20 per 60 s per IP, answered `429` at the Worker before the DO (no timed block: the binding has none). This counts failures after the DO answered, so it is not what keeps unauthenticated calls off the DO: see the next row |
| Pre-DO calls into a store (POS connect; `redeem`, `reveal`, `finish`; `/api/stores/…`) | binding `PREAUTH_LIMITER`: 120 per 60 s per IP per traffic class (`pos`, `pair`, `api`), checked after shape, route/method/query, and store-id MAC checks and **before** `getByName`. Separate scopes keep pairing floods from starving POS reconnects or store API traffic |
| POS socket (per socket, in DO memory, no storage writes) | `hello` once; 60 requests per minute; `pair.open` burst 3 then 1 per 10 s. Over it: close `4429`, and that store's reconnects get `429` for 60 s (one meta row written, only when abused). Bounds D1 writes per store to a handful per minute |
| POS side (its own, protocol.md 5.2) | one open session, one outstanding attempt, 3 attempts per code, 20 claims per day |
| Request bodies | read as a stream and cut at 4 KiB, so a chunked upload without `Content-Length` is never read in full |
| Sizes | request body at most 4 KiB, reply at most 1 MiB, frame at most 1 MiB |
| POS reconnect | at most 1 accepted connect per 5 s per store (`429` with `Retry-After`) |

Unauthenticated floods are stopped at the edge (WAF, DDoS) or at the Worker (shape and MAC checks, binding), so they never bill DO time. A wrong-code request that passes the WAF costs one Worker request and one D1 read.

## 8. Security and privacy

- TLS only; HSTS; `Cache-Control: no-store`; no CORS wildcard (RevFlo is native, so allow its origins only).
- Secrets are stored hashed (SHA-256 of 256-bit random values, constant-time compare). Phone token in RevFlo secure storage (existing). POS credential in `safeStorage`.
- Only a store profile, device list and audit kinds persist. Turn off Workers Logs request-body capture; sample logs; never log tokens or report payloads.
- The relay is a pass-through: the DO cannot decide anything, and the POS validates each `report.get` against its existing allow-list (view, date and range bounds up to 370 days, limit 1 to 100), just as it does for `executeRelayCommand` today.
- Threat notes: stolen phone → revoke from the POS. Stolen POS credential → re-enrol (the old store is blocked in the admin API). Cloudflare cannot read report bodies (below).

**End-to-end encryption of reports (v1).** Platform crypto only: Node `crypto` in Electron, WebCrypto (`crypto.subtle`) in the Capacitor webview.
- **Algorithm:** AES-256-GCM, 12-byte random nonce per message (fresh from `randomBytes` / `getRandomValues`; volumes are far below the 2^32 random-nonce bound), 16-byte tag. `K_dev` is 32 random bytes per device. Key wrap by route: QR `W = HKDF-SHA256(P, salt = store_id ‖ key_id, info = "floconnect-wrap-v1")`, aad `"wrap" ‖ store_id ‖ key_id`; manual `W = HKDF-SHA256(ECDH Z, salt = T, info = "floconnect-wrap-v2")` (section 5), aad `"wrap2" ‖ store_id ‖ device_id ‖ key_id`. `wrapped_key = nonce ‖ AES-GCM(W, K_dev, aad)`. `key_id = first 8 bytes of SHA-256(K_dev)`, base64url. ECDH is P-256 because WebCrypto and Node both support it (X25519 is not in every WebView).
- **Report reply:** `ct = AES-GCM(K_dev, nonce, JSON(result), aad = "rep1" ‖ store_id ‖ device_id ‖ key_id ‖ rid ‖ SHA-256(canonical query))`. The phone makes a random 128-bit `rid` per request (header `X-Flo-Rid`) and rejects any reply whose AAD does not verify, so a response cannot be replayed for another request, device, store or query, and the relay cannot alter the query unnoticed. The plaintext carries `generated_at`; the phone rejects it if over 5 minutes old.
- **In clear (server-visible):** store_id, device_id, proto, `rid`, the query (view and dates), sizes, timing, error codes, profile (name, currency, locale, timezone), device names and pairing metadata. Server sees *that* a report was asked for, never its numbers.
- **Not covered:** a malicious relay can drop or delay replies (denial only) and, since the query is unencrypted, learn which views are used. Revoked phones keep what they already fetched. In the manual route, an owner who approves without comparing numbers (or a 10^-6 match) gives a relay `K_dev`. In the QR route, confirming an untrusted custom host trusts that host with the phone's tokens.
- **Keys at rest:** POS stores `K_dev` map in `safeStorage`; the phone stores `K_dev` in secure storage with its token. Losing either means re-pairing.

## 9. Cost estimate

Checked on developers.cloudflare.com on 2026-12-04: [DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/), [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/), [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/), [DO WebSockets](https://developers.cloudflare.com/durable-objects/best-practices/websockets/), [DO state API](https://developers.cloudflare.com/durable-objects/api/state/).
- Workers Paid: $5/month minimum. Workers: 10M requests/month included then $0.30/M; CPU 30M ms included then $0.02/M ms (static asset requests free).
- DO (SQLite, paid): 1M requests included then $0.15/M; duration 400k GB-s included then $12.50/M GB-s; billable amounts are **rounded up to the next million** (docs example: 500k GB-s billed as 1M). Incoming WebSocket messages bill at 20:1; a request is needed to open the socket; no charge for outgoing messages or **incoming protocol pings**; auto-response messages accrue no duration. Hibernated objects accrue no duration. DO SQLite: 25B rows read and 50M rows written included, 5 GB storage. D1: same row allowances, 5 GB, $0.75/GB-mo beyond.
- **Still unverified:** whether text auto-response messages count toward the 20:1 request billing (docs only say no duration; I conservatively count them), the edge idle timeout (not in docs), whether WAF-blocked or DDoS-mitigated requests bill as Workers requests (inferred not), and whether Rate Limiting binding calls bill beyond the Worker invocation. Rate-limit facts and sources are in section 7.

Per store per month: POS online 12 h/day with a 30 s text ping = 43.2k messages = 2.2k DO request-equivalents; 5 reconnects/day (150 upgrades + 150 hellos at 1/20 = about 160); 10 reports/day (300 DO requests, 300 Worker requests, 300 replies at 1/20 = 15); 10 summaries/day (300 DO + 300 Worker); pairing about 20 (claim, reveal, finish and three POS messages; plus one D1 read per claim). Total about **3.0k DO request-equivalents** and about **0.8k Worker requests** (CPU a few seconds, negligible). Each report holds the DO about 1 s at 128 MB: about 40 to 45 GB-s.

| Stores | Worker req | DO req | DO GB-s | Estimated total |
| --- | --- | --- | --- | --- |
| 100 | 80k | 0.3M | 4.5k | **$5.00** (inside every allowance) |
| 1,000 | 0.8M | 3M | 45k | **about $5.30** (2M billable DO requests) |
| 10,000 | 8M | 30M | 450k | **about $22 worst case**: DO requests 29M × $0.15 = $4.35, plus duration 50k over the allowance rounded up to 1M GB-s = $12.50 (about $9.35 if the rounding does not apply) |

Real risk is behaviour, not volume: a reconnect loop, a polling client, or a chatty ping would multiply DO requests. Mitigations: 1-hour backoff on `4426`/`4403`, the 5 s connect throttle, no timers or alarms, a weekly check of the usage page, and a [DO spending limit](https://developers.cloudflare.com/durable-objects/platform/spend-management/). If text pings turn out to bill as full requests (20x), 3.0k becomes about 45k per store (about $0.5 more at 100 stores, $6.6 more at 1,000 stores); lengthen the interval to 60 s then. Set a billing notification at $15.

## 10. Required changes

**FloCafe** ((FloCafe repository))
- New `main/services/connect/` (`connector.ts`, `credential.ts`, `settings.ts`) copied in shape from `main/services/gateway/` (outbound WSS, backoff, safeStorage). Shared types go in new `shared/connect-protocol.ts`, reusing the envelope helpers from `shared/gateway-protocol.ts`.
- Extract the live-report builders (`buildLiveReportBaseMeta` at `main/services/cloud-sync.ts:995`, the `report.*` cases at `:3885-3893`, and the `LIVE_REPORT_*` constants at `:863-871`) into `main/services/live-reports.ts`. FloConnect's `report.get` calls them; FloAdmin telemetry stays in cloud-sync.
- Remove the FloAdmin RevFlo path from `cloud-sync.ts`: the `/api/pos/relay` socket and its HTTP fallback (`:74`, `relayEndpoint` `:853-857`, `relaySocket` state `:1270-1290`, `executeRelayCommand` `:3535`, endpoint use `:3691`; re-grep `relaySocket` when editing, as heartbeats near `:3285-3321` also use it), and the FloAdmin pairing methods `generatePairingCode` and `listPairedDevices` (`:3213`, `:3224`). The Cloud settings UI then shows the QR, the 8-character code, pending pairing prompts and a device list with Revoke (locate the renderer settings page that calls them).
- New `main/services/connect/crypto.ts` (Node `crypto`: AES-256-GCM, HKDF, ECDH P-256, SHA-256): generate `K_dev` per pairing, wrap under `P` (QR) or the ECDH key after approval (manual), encrypt each `report.get` reply with the section 8 AAD, keep the `K_dev` map in `safeStorage`, delete on revoke. The commitment/SAS transcript builder lives in `shared/connect-protocol.ts` and is checked against RevFlo with shared test vectors. Show the QR (with `k=`, `h=`) and the 8-character code; on `pair.claim` show the request, then the 6-digit number with **Approve** and **Reject** (Approve enabled only once the number is visible). Send a text `"ping"` every 30 s.
- Settings > Advanced: **Server URL** field (default `https://connect.flo.best`, https-only validation per section 5, warning that changing it means re-enrolling and re-pairing).
- Send `proto` and app version in `hello`. Show the update message on `4426`. No connection in Offline or Demo mode (same rule as the gateway). Owner-facing opt-in toggle for sharing reports.
- Update `docs/reference/gateway-protocol.md` cross-links and add `docs/reference/connect-protocol.md`.

**RevFlo** (RevFlo repository)
- `www/js/api.js:38` `BASE` stops being a constant: it becomes the per-store `origin` (default `https://connect.flo.best/api`), no redirects followed, token sent only to that origin. Add the `X-Flo-Proto` header. Redeem body at `:917` adds `device_name` (QR route); add `claim`, `reveal` and `finish` calls for the manual route. Summary (`:1035`) and `live/report` (`:1072`) paths stay unchanged. `api.js` maps by HTTP status, not by these code strings: 401 at `:675`, 503/504/408 at `:718` (error code `pos_offline_or_timeout`, `:51`), and `pos_update_required`/`app_update_required` at `:753-754`. Check `store_offline` and `device_revoked` hit those paths, and add the `store_offline` copy in `www/js/i18n`.
- New `www/js/crypto.js` (WebCrypto: AES-GCM, HKDF, ECDH P-256, SHA-256): parse `k=` from the QR, or run the commit/reveal/SAS steps for the manual code and derive `W` from ECDH, unwrap `wrapped_key`, store `K_dev` in secure storage with the token, send `X-Flo-Rid`, verify AAD and decrypt each report before `report-contract.js` validation; purge on 401. Confirm `crypto.subtle` (P-256 ECDH, HKDF) works in the Capacitor WebViews on iOS and Android.
- `www/js/pages/pair.js`: parse the `flo://pair?…` QR (jsQR already bundled) and a manual flow: 8-character code input, then the 6-digit number screen ("Approve on the POS only if it shows the same number"), then a wait with cancel. Add Settings > Advanced **Server URL** (default `https://connect.flo.best`, https-only), and a confirm dialog when the QR `h=` differs from both the default and the saved field. Persist `generation`/`key_id` from the redeem response (result `:274`, saved `:341-342`). Unchanged: report cache, `report-contract.js` validation, and the no-polling behaviour.
- No `connect-src` CSP was found in `www/index.html`; still check the Android/iOS network config for the new host. Update `masterplan.md` and `README.md` (which still describe `relay.flopos.com` and FloAdmin) and the Phase 6 docs.

## 11. Milestones and acceptance checks

| # | Milestone | Acceptance |
| --- | --- | --- |
| M0 | Repo, wrangler, D1 migration, CI, vitest plugin | `wrangler dev` serves `/healthz`. Tests run in CI. |
| M1 | Enrol, POS socket, hello, versioning, 30 s text auto-response ping | A test POS stays connected 10 min with the DO hibernated (no duration accrues). Cutting the POS network without a FIN shows `store_offline` within 75 s, and a request inside that window gets 504. `proto` below the minimum gets 426/4426 and the client stops reconnecting. A forged `store_id` gets 404 without creating a DO. |
| M2 | Pairing and revocation | QR and manual code both pair. A code works once and expires at 5 min. No token or device row exists before Approve (test). Honest runs show matching numbers; a test relay that swaps keys gets a different number and cannot choose one. Reject burns the code; a second claim during an attempt gets `pair_unavailable`; 3 attempts burn a code; the 120 s deadline frees it. 100 wrong codes from one IP get 429 while another IP still pairs. Server DB and logs never contain `P`, `k=`, `K_dev`, `Z` or private keys (grep test). Revoking a device gives `401 device_revoked` on its next call. The 11th device is refused. Server URL: http, userinfo and IP-literal values are rejected; a QR with a custom host asks for confirmation; a token is never sent to another origin. |
| M3 | Report relay | A mock POS answers `report.get` in under 1 s. With no POS socket, 503 `store_offline` is immediate. A silent POS gives 504 at 15 s. Rate limits return 429. The WAF rule and binding are tested in a staging zone, including per-location behaviour. No payload appears in logs or SQLite (grep test). A tampered `ct`, `rid`, query or device_id fails verification on the phone; a revoked device gets no new ciphertext. |
| M4 | FloCafe integration | A real FloCafe enrols, shows the QR, answers every report view (`dashboard`, `hourly`, `sales`, `items`, `payments`) with output identical to today's relay. Sleep/wake reconnects. Removing the FloAdmin relay leaves FloAdmin telemetry working. |
| M5 | RevFlo integration | Existing Playwright and unit tests pass against the new base URL. Pair by QR and by manual code, decrypt and view each report, see "offline" with the POS closed, and see the phone removed after a POS revoke. |
| M6 | Cost and beta | A 24 h soak with 20 simulated stores matches the section 9 estimate within 2x on the dashboard. Rollout runbook and a billing alert are in place. |

## 12. Open questions

1. **Remaining unverified:** whether text auto-response messages bill at the 20:1 request ratio, Cloudflare's WebSocket idle timeout (not documented), and whether WAF-blocked and binding calls bill (section 7), and how closely the per-location binding tracks its limit. Measure in M1/M3/M6.
2. **Open enrolment:** the daily new-store cap is global, so an attacker could use it up and block others' enrolment (what was removed from pairing). **Decided by the owner:** keep the global cap, default 500 new stores per day (configurable without code changes, reversible later). Context: about 4-5K installs in the last 3 months (about 55/day). A capped enrolment is retried by the POS later with a clear message, and the owner is alerted when the cap is hit. Still open: is a per-IP limit plus that alert enough, or is an installer/licence token from the FloCafe build needed?
3. **Credential recovery:** is re-enrol and re-pair acceptable, or should the owner be able to restore a store identity from a backup?
4. **E2EE follow-ups:** the query (view and dates) stays in clear; encrypt it too only if that metadata matters. Is a 6-digit comparison number (10^-6 per attempt, visible to the owner) enough, or use 8 digits?
5. **RevFlo `generation`/`key_id` semantics** (`www/js/state.js`, `pair.js`): `key_id` is now the `K_dev` fingerprint (section 8); confirm that device_id plus a per-store epoch maps cleanly.
6. **Per-POS hostnames:** none are needed in v1. They arrive with online ordering (wildcard `*.flo.best`). Confirm that flo.best is on Cloudflare with Universal SSL and that one-level wildcard coverage is enough.
7. **Multi-product:** one DO class with a `product` field (FloRetail, FloSalon) or separate namespaces per product? Recommend one.
8. **Custom servers:** RevFlo remembers a confirmed custom host per store only (as designed); should it also offer to save it into the Advanced field?
9. **Retention:** is it acceptable that a store which never reconnects keeps a DO and D1 row forever? An admin purge command is likely enough.
