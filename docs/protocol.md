# FloConnect protocol v1

The wire contract between the server (this repo), a POS (FloCafe) and a phone app (RevFlo). It is precise enough to implement either client from this page. Design and reasoning: [design.md](design.md). Code that must be shared byte for byte: [`shared/transcript.ts`](../shared/transcript.ts) and [`shared/test-vectors.json`](../shared/test-vectors.json) (copy both into each client and run the vectors in its tests). Reference implementations: [`test/ref/pos.ts`](../test/ref/pos.ts) (Node `crypto`), [`test/ref/phone.ts`](../test/ref/phone.ts) (WebCrypto).

## 1. Conventions

- Version: integer `proto`, currently `1`. Old peers are refused, not served (section 9).
- JSON is UTF-8. Unknown fields are ignored. Every HTTP response has `Cache-Control: no-store`.
- Binary values are **unpadded base64url** (`b64u`), except the commitment `commit`, which is 64 lowercase hex characters, and ids, which are lowercase hex.
- `lp(x)` = 4-byte big-endian length, then `x` (strings are UTF-8). `‖` is concatenation. Numbers in transcripts are ASCII decimal strings.
- Ids: `store_id` = 24 hex (16 random + 8 MAC). `device_id` = 16 hex. `attempt_id` = `store_id` + 16 hex (40). `rid` = b64u of 16 random bytes (22 chars). `key_id` = b64u of 8 bytes (11 chars).
- Time: epoch milliseconds, except `paired_at` (ISO 8601) and `last_used_day` (`YYYY-MM-DD`, UTC).
- Host: lower-case, with `:port` only if not 443 (for local testing: whatever the URL's host is). Each side uses **its own configured** server host in the transcript.

### Errors

HTTP errors are `{ "error": { "code", "message", ["min_version"], ["final"] }, "message" }`. The top-level `message` duplicates `error.message` for RevFlo's error parser, which reads a string `error` or else `message`.

| Status | `code` | When |
| --- | --- | --- |
| 400 | `bad_request` | malformed JSON, shape or field |
| 401 | `unauthorized` | missing/invalid/unknown token (or POS credential) |
| 401 | `device_revoked` | the token was valid but the POS or the phone revoked it. **Purge the token and `K_dev`.** |
| 403 | `store_blocked` | operator blocked the store |
| 403 | `bad_request` | browser `Origin` header on non-browser `/v1/*` POST routes |
| 404 | `pair_unavailable` | uniform: unknown, expired, used, burned, busy or replaced code/QR/attempt |
| 404 | `not_found` | unknown path or store |
| 405 | `bad_request` | wrong method (with `Allow`) |
| 408 | `pair_timeout` | `finish` only (section 4) |
| 409 | `pair_rejected` | the owner rejected the phone |
| 409 | `device_limit` | 10 active phones already |
| 413 | `payload_too_large` | request body over 4 KiB |
| 415 | `bad_request` | missing `Content-Type: application/json` on non-browser `/v1/*` POST routes |
| 426 | `pos_update_required` / `app_update_required` | protocol too old; carries `min_version` |
| 429 | `rate_limited` | with `Retry-After` (seconds) |
| 429 | `busy` | 4 report requests already in flight to the POS |
| 500 | `internal` | unexpected server error or missing server configuration |
| 502 | `bad_reply` / `reply_too_large` | the POS answered with something invalid, or over 1 MiB |
| 503 | `store_offline` | no live POS socket |
| 504 | `pos_timeout` | the POS did not answer in 15 s |

A failed POS reply (`ok:false`) with no `error` object is treated as `bad_reply` (502). Any other `code` on a report is a POS error passed through in clear (status 400-599; a POS-sent 401, 403 or 426 is turned into 502 and reserved relay codes such as `device_revoked`, `store_blocked`, `app_update_required`, `pos_update_required` or `unauthorized` become `bad_reply` so a POS cannot make the app purge its token or spoof an update/block).

RevFlo parses both HTTP status and `error.code` (`device_revoked`, `store_offline`, `store_blocked`, `busy`, `pair_rejected`, `pair_timeout`, `device_limit`, `pos_update_required`, `app_update_required`). Note `busy` is 429 here (design section 3), not 409.

## 2. Enrolment (POS, HTTP)

`POST /v1/enroll` with `Content-Type: application/json` (no browser `Origin` header) and body `{ "proto":1, "product":"flocafe", "app_version":"1.2.3", "name":"Cafe" }` (at most 4 KiB) → `201 { "store_id", "credential":"flo_cn_<store_id>_<43 b64u>" }`, shown once. Errors: 400, 403 (cross-origin), 413, 415, 426, `503 enrol_capped` (with `Retry-After`), 429.

## 3. POS WebSocket

`GET /v1/pos/connect?proto=1` with `Upgrade: websocket` and `Authorization: Bearer <credential>`. Refusals: 400, 401, 403 `store_blocked`, 404, 426, 429 (`Retry-After`; one accepted connect per 5 s per store). One socket per store; a newer one closes the older with `4000`.

Frames are text JSON, at most 1 MiB. Close codes: `4000` replaced, `4403` blocked, `4408` POS timeout (server dropped it), `4426` update required, `4429` too many requests. After `4403` or `4426` the POS must not reconnect for at least 1 hour; after `4429` not for 1 minute (the server answers 429 with `Retry-After` until then); otherwise reconnect with jittered backoff 2 s to 2 min.

Per-socket request limits (counted in server memory; matched replies to in-flight server requests and the text `ping` do not count, while unsolicited or unmatched replies do): `hello` **once per socket** (a reconnect is a new socket and sends its own `hello`); at most 60 requests or unsolicited replies per minute; `pair.open` at most 3 in a burst, then 1 per 10 s. Going over closes the socket with `4429`. Showing the QR again takes one `pair.open`, so ordinary use never comes near these.

Liveness: the POS sends the **text** `ping` every 30 s; the runtime answers `pong` by itself. No protocol-level pings. The store counts as online if a `hello` was accepted and the last pong is under 75 s old.

Envelope: request `{ "v":1, "id":"<1-64 chars>", "type", "payload" }`; reply `{ "v":1, "type":"reply", "re":"<id>", "ok":true, "payload" }` or `{ ..., "ok":false, "error":{ "code","message","status" } }`. Either side may send requests. Every request must be answered except `device.event`.

### POS → server

| `type` | payload | reply payload |
| --- | --- | --- |
| `hello` (first, required) | `{ proto, app, app_version, report_contract:[1], profile:{ name, currency, symbol, locale, timezone, business_day_start } }` | `{ server_time, min_proto, devices:[...] }`. Old `proto`: error reply (426) then close `4426` |
| `pair.open` | `{ wrapped_key, key_id, revoke_all?:bool }` | `{ code, qr, expires_at }` |
| `pair.decision` | `{ attempt_id, approve:bool, wrapped_key?, key_id? }` | `{ ok:true }` |
| `devices.list` | `{}` | `{ devices:[{ device_id, name, platform, key_id, created_at, last_used_day }] }` (active only) |
| `device.revoke` | `{ device_id }` or `{ all:true }` | `{ revoked:n }` |

Errors in replies use the codes above (`bad_request`, `not_ready` before `hello`, `unknown_type`, `pair_unavailable`, `pair_expired` (410), `device_limit`).

`pair.open`: `wrapped_key` is 60 bytes b64u (80 chars: nonce 12 ‖ 32 ciphertext ‖ 16 tag), `key_id` 8 bytes. It replaces any open session and aborts any undecided attempt. `revoke_all:true` first revokes every device and increments `generation`. The reply `qr` is `flo://pair?s=<store_id>&p=<22 b64u>&h=<host>`; **the POS appends `&k=<P as b64u>`** (the server never sees `P`). `code` is 8 Crockford characters, valid 5 minutes (`expires_at`), single use.

`pair.decision` approve needs `wrapped_key` and `key_id` (as above). Only valid while the attempt is in state "revealed" and before its deadline.

### Server → POS

| `type` | payload | reply payload |
| --- | --- | --- |
| `pair.claim` | `{ attempt_id, device_id, device_name, platform }` | `{ commit }` (64 hex) |
| `pair.reveal` | `{ attempt_id, pka, na }` | `{ pkb, nb }` |
| `report.get` | `{ rid, device_id, kid, query }` | `{ enc:1, kid, n, ct }` or an error reply |
| `device.event` | `{ kind:"paired"\|"revoked", device:{ device_id, name, platform, key_id, created_at, last_used_day } }` | none needed |

The POS reply timeout is 15 s. On `device.event paired` from the **QR** route the POS binds the pending `K_dev` with that `key_id` to `device.device_id`. On `revoked` it **deletes** that device's `K_dev`.

**Reconnect reconciliation (normative).** `device.event` is fire-and-forget and is not delivered while the POS socket is offline or reconnecting. On every reconnect, once `hello` succeeds, POS clients MUST reconcile their local `K_dev` map against `hello.devices` (or fetch `devices.list` if talking to an older relay that omits it): bind any pending QR key whose `key_id` appears for a new `device_id`, and delete any local key whose `device_id` is no longer active (subject to a short grace period for an in-flight manual approval).

## 4. Phone HTTP API

Base `https://<server>/api`. **Every request** carries `X-Flo-Proto: 1` (missing or too low → `426 app_update_required`). Authenticated requests carry `Authorization: Bearer flo_dv_<store_id>_<device_id>_<43 b64u>`. Bodies are JSON, at most 4 KiB. CORS allows only the configured app origins (default `capacitor://localhost`, `https://localhost`, `http://localhost`) for methods GET, POST, DELETE and headers `Authorization, Content-Type, X-Flo-Proto, X-Flo-Rid`; `Retry-After` is exposed. Never follow redirects with a token.

Common fields: `device_name` 1-64 chars without control characters; `platform` 2-16 lower-case letters (`ios`, `android`); `app_version` 1-32 chars.

### Pairing bundle (success of `redeem` and `finish`)

```json
{ "device_token": "flo_dv_…", "generation": 1, "key_id": "<11 b64u>", "wrapped_key": "<80 b64u>",
  "store": { "id", "name", "currency", "currency_symbol", "locale", "timezone", "business_day_start", "paired_at" } }
```

`generation` starts at 1 and increases on `revoke_all`. `key_id` is the `K_dev` fingerprint.

### `POST /api/pairing/redeem` (QR route)

`{ store_id, p, device_name, platform, app_version }` → bundle. `p` is the 22-char secret from the QR. `404 pair_unavailable` for a wrong `p`, a forged `store_id`, an expired or used QR; `409 device_limit`. The phone then unwraps `wrapped_key` with `k` from the QR (section 6.1).

### `POST /api/pairing/claim` (manual route)

`{ code, device_name, platform, app_version }`. The code is normalised first (section 6.2). → `{ attempt_id, attempt_secret, device_id, store:{ id, name }, commit, deadline }` (`attempt_secret` 43 chars; `deadline` epoch ms, 120 s). `404 pair_unavailable` for every unusable code, including one with an active attempt or 3 used attempts. `429` (5 claims/min per IP, and 10 claims/hour per store), `409 device_limit`, `503/504` if the POS is offline or silent. **No token, key or device row exists at this point.**

### `POST /api/pairing/reveal`

`{ attempt_id, attempt_secret, pka, na }` (`pka` 65-byte point b64u = 87 chars, `na` 16 bytes = 22 chars) → `{ pkb, nb }`. Accepted once per attempt. The phone must verify `commit` now (section 6.2) and abort on mismatch. Errors: 404 `pair_unavailable` (including a second reveal), 400, 503/504.

### `POST /api/pairing/finish`

`{ attempt_id, attempt_secret }`. Long poll: the server answers within 25 s.
- `200` bundle (once; a repeat is 404);
- `409 pair_rejected`;
- `408 pair_timeout` with `error.final:false`: no decision yet, call again (up to 5 times);
- `408 pair_timeout` with `error.final:true`: the attempt is over, stop;
- `404 pair_unavailable`: unknown or ended attempt.

The phone then derives `W` and unwraps (6.2); on any failure it calls `DELETE …/device` and discards everything.

**Single-delivery semantics (`redeem` and `finish`).** Because the server never stores plaintext device tokens, `redeem` and `finish` burn the session/attempt as soon as the `200` bundle is minted. If the network drops after the server commits and before the phone receives the `200` response, a retry returns `404 pair_unavailable` and the phone remains unpaired while the store holds an unused device entry (`last_used_day: null`). The owner can pair again with a fresh code/QR and revoke the unused entry from the POS device list.

### `GET /api/stores/{store_id}/summary`

→ `{ "store":{ id, name, currency, currency_symbol, locale, timezone, business_day_start }, "connection":"relay_connected"|"store_offline", "generation":n }`. Never wakes the POS.

### `GET /api/stores/{store_id}/live/report?view=…`

Header `X-Flo-Rid: <rid>` (required, fresh random 16 bytes per request). Query fields (others are ignored by everyone): `view` (required, `[a-z0-9_]{1,32}`), `date`, `from`, `to` (`YYYY-MM-DD`), `range` (`[a-z0-9_-]{1,16}`), `group_by`, `sort_by` (`[a-z0-9_]{1,32}`), `limit` (1-3 digits). A repeated key or bad shape is `400`. The server forwards these in clear and does not judge them; the POS applies its own allow-list.

→ `200 { "enc":1, "kid", "n", "ct" }` exactly as the POS sent it. Errors: `401 device_revoked`, `429 rate_limited` (30/min per device, 120/min per store) or `busy`, `503 store_offline`, `504 pos_timeout`, `502`, or a POS error in clear. Safe to retry (idempotent). Decryption: section 7.

### `DELETE /api/stores/{store_id}/device`

The phone unpairs itself → `200 { "revoked":1 }`. The POS gets `device.event revoked`.

## 5. Pairing flows

### 5.1 QR route

1. POS makes `K_dev` (32 random bytes) and `P` (32 random bytes); `key_id = keyId(K_dev)`; `wrapped_key` per 6.1. It sends `pair.open` and shows `qr + "&k=" + b64u(P)` and `code`.
2. Phone scans, checks `h` (section 8), calls `redeem`, unwraps `K_dev`, stores token and `K_dev`.
3. The server burns the session (QR and code) and sends `device.event paired`; the POS binds `K_dev` to `device_id` by `key_id`.

### 5.2 Manual route

1. Owner types the code. Phone: `claim`. Server → POS `pair.claim`. The POS creates an ephemeral P-256 key `(skb, pkb)` and `Nb` (16 random bytes), builds `ctx` (6.2) with the code **it** holds, replies `commit = C`. It shows "Pairing request from <name>" (no number yet).
2. Phone creates `(ska, pka)` and `Na`, sends `reveal`. Server → POS `pair.reveal`. The POS accepts only the **first** `(pka, Na)` for this attempt, computes `T` and the number, replies `(pkb, Nb)`, and shows the number with Approve and Reject (Approve enabled only now).
3. Phone checks `C`, computes `T` and the number, shows it. The owner compares on the POS and taps Approve **only if equal**.
4. Approve: POS creates `K_dev`, `Z = ECDH(skb, pka)`, wraps (6.2), sends `pair.decision`, binds `K_dev` to `device_id`, drops `skb`. Only now the server creates the device row; `finish` delivers the bundle once. Reject: the server burns the code; `finish` gets `409`.

Server limits: attempt deadline 120 s from `claim` (covers all steps); one active attempt per session; 3 attempts per code; Approve, Reject, QR redeem, or blocking the store burns the session; a POS socket loss or a new `pair.open` ends an undecided attempt; an approved bundle not fetched by the deadline is discarded with its device row (and the POS receives `device.event revoked` so it drops `K_dev`). While an approved attempt waits for its phone, no new claim is accepted until it is collected, expires, is revoked, or the store is blocked (so its device row can never be orphaned).

**POS-side limits (normative).** The server's limits do not protect against a malicious relay, because the relay *is* the server: it can send `pair.claim` and `pair.reveal` as often as it likes, work out the POS's number for each try (everything in `T` is public) and keep the try whose number equals the phone's. So the POS enforces these itself and must not rely on the server for any of them:

1. **Open session only.** Accept `pair.claim` only while the session from this POS's own `pair.open` is live: its reply was received, its local expiry has not passed (clamp server-supplied `expires_at` to at most 5 minutes from receipt and fail closed on non-finite or non-future values), and the code has not been burned. Use the code this POS holds, never one supplied by the server. Otherwise reply with an error (for example `pair_unavailable`, 409) and show nothing.
2. **One outstanding attempt.** At most one attempt is open at a time (claimed, revealed or waiting for the owner). A new `pair.claim` while one is open is refused. **A prompt that is on screen is never replaced or dismissed by a later message.** An attempt ends on Approve, Reject, its own 120 s deadline (clocked by the POS from the `pair.claim` it received), a lost socket, or a new `pair.open`.
3. **3 attempts per code, counted on the POS.** The count belongs to the code, not to the socket: a reconnect keeps it. A fourth `pair.claim` burns the code locally (the POS then needs a new `pair.open`). Approve and Reject burn it too.
4. **Global per-day limit.** At most 20 accepted `pair.claim` in any 24 hours, over all codes. This bounds a relay that makes the owner open code after code (each failed attempt invites the owner to try again). Over the limit the POS refuses claims and may tell the owner to try tomorrow. Keep the timestamps (they are small) so a restart does not reset the limit.
5. **First reveal only** (already in step 2 above), and `attempt_id` must be `store_id` + 16 hex and `device_id` 16 hex; anything else is refused.

With these, a relay gets at most 3 numbers per code and 20 per day, and each one is a prompt the owner can see and reject, so the odds stay at 10^-6 per try. The reference implementation is `RefPos` in [`test/ref/pos.ts`](../test/ref/pos.ts) (tested in `test/pos-limits.test.ts`); [`scripts/mock-pos.mjs`](../scripts/mock-pos.mjs) uses it.

## 6. Crypto bytes

All of this is implemented in `shared/transcript.ts`; the vectors fix every value. SHA-256, HKDF-SHA256, AES-256-GCM (12-byte random nonce, 16-byte tag), ECDH P-256. Public keys are 65-byte uncompressed points; `Z` is the 32-byte x-coordinate.

### 6.1 QR wrap

```
key_id     = b64u(SHA-256(K_dev)[0..8])
W          = HKDF-SHA256(ikm = P, salt = lp(store_id) ‖ lp(key_id), info = "floconnect-wrap-v1", L = 32)
aad        = lp("wrap") ‖ lp(store_id) ‖ lp(key_id)
wrapped_key = b64u( nonce(12) ‖ AES-256-GCM(W, nonce, K_dev, aad) )      // ciphertext ‖ tag, 32+16 bytes
```

### 6.2 Manual route

```
code   : 8 chars of 0-9A-HJKMNP-TV-Z. Normalise typed input: upper-case, drop spaces and "-", O→0, I→1, L→1.
ctx    = lp("floconnect-pair-v1") ‖ lp(proto) ‖ lp(host) ‖ lp(store_id) ‖ lp(device_id)
         ‖ lp(code) ‖ lp(device_name) ‖ lp(platform)
C      = SHA-256( lp("fc-commit") ‖ ctx ‖ lp(pkb) ‖ lp(Nb) )              // hex on the wire
T      = SHA-256( ctx ‖ lp(pka) ‖ lp(pkb) ‖ lp(Na) ‖ lp(Nb) )
SAS    = (u32be(SHA-256("fc-sas" ‖ T)[0..4]) mod 1,000,000), zero-padded to 6 digits
Z      = ECDH(skb, pka) = ECDH(ska, pkb)
W      = HKDF-SHA256(ikm = Z, salt = T, info = "floconnect-wrap-v2", L = 32)
aad    = lp("wrap2") ‖ lp(store_id) ‖ lp(device_id) ‖ lp(key_id)
wrapped_key = b64u( nonce(12) ‖ AES-256-GCM(W, nonce, K_dev, aad) )
```

`device_name` and `platform` are the values the phone sent in `claim` (the POS got the same from the server; a changed value changes `C`). Note `"fc-sas"` is raw bytes (no `lp`), and `ctx` is not length-prefixed again inside `C` and `T`. The phone verifies `C` against `commit` before showing the number, and checks that `SHA-256(K_dev)` gives the delivered `key_id`.

The device token secret in the manual route is **random**: the server mints 32 random bytes (b64u) when `finish` delivers the bundle, stores only their SHA-256, and sends the token once. It is unrelated to `attempt_secret` (which crosses the wire several times and expires with the attempt), and no token exists before delivery. Clients treat the token as opaque, so there is nothing to compute and no test vector for it.

### 6.3 Report encryption

```
canonical query : see 6.4
aad = lp("rep1") ‖ lp(store_id) ‖ lp(device_id) ‖ lp(key_id) ‖ lp(rid) ‖ lp(SHA-256(canonical query))
reply = { enc:1, kid:key_id, n:b64u(nonce 12), ct:b64u( AES-256-GCM(K_dev, nonce, UTF8(JSON.stringify({ result:{ …, meta:{ generated_at } } })), aad) ) }   // ciphertext ‖ tag
```

The POS must use the `query` and `rid` it received, the `device_id` it received, and the key it holds for that device; if it holds none it replies with an error (for example `no_key`, 404).

### 6.4 Canonical query

1. Only these eight keys count, in this order: `date, from, group_by, limit, range, sort_by, to, view`. All other keys are ignored by every party.
2. A value that is absent, `null` or `""` is dropped.
3. `limit` is a non-negative integer written in decimal with no leading zeros, so `7`, `"7"` and `"007"` are equal. Anything else is a string, used as is.
4. Each pair is `key=value`; values are percent-encoded from their UTF-8 bytes: everything except `A-Z a-z 0-9 - . _ ~` becomes `%XX` (upper-case hex).
5. Pairs are joined with `&`, with no leading `?`. The empty query is `""`.

The POS receives `query` as a JSON object (strings; `limit` as a number) and hashes this canonical form.

## 7. Phone: reading a report

1. Make `rid` (16 random bytes, b64u). Send `GET …/live/report?<query>` with `X-Flo-Rid`.
2. On `200`: require `enc == 1` and `kid == key_id` stored at pairing. Build `aad` (6.3) from **your own** `store_id`, `device_id`, `key_id`, `rid` and query, and AES-GCM-decrypt. Any failure (wrong rid, query, device, store, key or a flipped byte) means reject.
3. Parse the plaintext; require `result.meta.generated_at` within the last 5 minutes. Then run the existing report-contract validation.
4. On `401` (either code) purge the token and `K_dev`.

## 8. Server URL and custom hosts

The field takes a bare `https` origin only: no userinfo, path, query, fragment, IP literal, `localhost`, single-label, empty-label or trailing-dot host (`shared/server-url.ts`; trailing-dot, empty-label, and hex-TLD validator fixes are enforced in `shared/server-url.ts` and pending client rollout to FloCafe and RevFlo's copied validators). A QR's `h=` equal to the default host or the saved field proceeds; any other host needs an explicit confirmation before any request. A store's token and `K_dev` are saved with its origin and are only ever sent there; no redirects.

## 9. Versioning

`MIN_POS_PROTO` and `MIN_APP_PROTO` live in the Worker's variables. Below the minimum: HTTP 426 (`pos_update_required` or `app_update_required`, with `min_version`), a WebSocket upgrade 426, or close `4426` after upgrade. No compatibility mode.

## 10. Server limits

| What | Limit |
| --- | --- |
| Request body | 4 KiB (413) |
| WebSocket frame, report reply | 1 MiB |
| Report requests in flight to a POS | 4 (`429 busy`; pairing steps are exempt) |
| Reports | 30/min per device, 120/min per store |
| Claims | 5/min per IP (Worker), 10/hour per store, 3 attempts per code |
| Bad tokens | 20/min per IP, then 429 |
| Pre-DO calls into a store (POS connect; pairing `redeem`/`reveal`/`finish`; `/stores/…`) | 120/min per IP per traffic class (`pos`, `pair`, `api`), answered 429 at the Worker **before** the Durable Object |
| POS socket | `hello` once; 60 requests or unsolicited replies/min (section 3); `pair.open` burst 3 then 1 per 10 s; over it: close `4429`, reconnect refused 60 s |
| POS (its own, section 5.2) | one open session, one outstanding attempt, 3 attempts per code, 20 claims per day |
| Body streaming | read as a stream and cut at 4 KiB (a chunked upload is not read past that) |
| Devices | 10 active per store |
| Code lifetime / attempt deadline / POS reply | 5 min / 120 s / 15 s |

Per-IP Worker limiters normalize IPv6 addresses to `/64` (IPv4-mapped IPv6 uses its IPv4).
