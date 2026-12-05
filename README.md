# FloConnect

Cloudflare-only, end-to-end encrypted relay between Flo POS desktop apps (FloCafe first; FloRetail and FloSalon later) and mobile clients (RevFlo).

The relay authenticates peers, routes pairing and report frames, and enforces rate limits - it never holds device encryption keys (`K_dev`), QR secrets (`P`), ECDH secrets (`Z`), or report plaintext.

```
FloCafe (Electron) ──outbound WSS──┐
                                   ▼
RevFlo (Capacitor) ──HTTPS──► Worker (connect.flo.best) ──► StoreRoom DO (one per store)
                                   │                          · Hibernating POS WebSocket
                                   │                          · SQLite: devices, pairing, profile
                                   └──► D1 (store directory, pairing-code lookup, daily cap)
```

- Wire contract (for implementing a POS or phone client): [docs/protocol.md](docs/protocol.md)
- Architecture, threat model, and Cloudflare cost estimate: [docs/design.md](docs/design.md)

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/worker.ts` | Edge Worker: routing, MAC/shape checks, CSRF/IPv6 rate limits, enrolment, admin block |
| `src/store-room.ts` | `StoreRoom` Durable Object (SQLite + hibernating WebSocket), one per store |
| `src/crypto.ts` | HMAC store-id MACs, SHA-256 hashing, timing-safe secret comparisons |
| `src/http.ts`, `src/env.ts` | Security headers, JSON error envelope, typed Worker bindings |
| `shared/protocol.ts` | Wire types, close codes, and limits (dependency-free; copied into POS and phone apps) |
| `shared/transcript.ts`, `shared/test-vectors.json` | Canonical crypto transcript bytes and fixed test vectors (regenerate with `npm run gen-vectors`) |
| `shared/server-url.ts` | Bare `https` origin validation for the apps' Server URL setting |
| `migrations/` | D1 schema (`0001_init.sql`) |
| `public/` | Static landing page (`index.html`) and security headers (`_headers`); served free |
| `scripts/` | Local dev tools: `mock-pos.mjs`, `mock-phone.mjs`, `gen-vectors.mjs` |
| `test/`, `test/ref/` | Vitest suite (`@cloudflare/vitest-plugin`) + reference Node POS and WebCrypto phone sides |
| `docs/` | `protocol.md` (normative wire spec) and `design.md` (architecture and cost model) |

## Quick start (local development)

Needs **Node 22.18+** (for native TypeScript type stripping in `scripts/mock-*.mjs`; CI runs Node 24).

```sh
npm ci
cp .dev.vars.example .dev.vars        # replace placeholders with `openssl rand -base64 32`
npx wrangler d1 migrations apply floconnect --local
npm run dev                           # http://localhost:8787 (try GET /healthz)
```

### Testing with the mock POS and mock phone

Start a mock POS in a second terminal:

```sh
npm run mock-pos                      # enrols, connects, pings every 30 s
npm run mock-pos -- --ping-ms 5000    # faster ping
npm run mock-pos -- --silent          # never pings (offline detection test)
npm run mock-pos -- --proto 0         # old protocol (gets 426 and stops retrying)
```

The mock POS accepts commands on stdin (`pair`, `pair-all`, `approve`, `reject`, `devices`, `revoke <id>`, `revoke-all`, `quit`) and answers `report.get` encrypted. Pair a mock phone in a third terminal:

```sh
# In the mock POS terminal, type: pair
npm run mock-phone -- pair-qr "flo://pair?..."   # or: pair-code <CODE> (compare 6-digit number)
npm run mock-phone -- summary
npm run mock-phone -- report sales --date 2026-12-04
npm run mock-phone -- unpair
```

Mock state is saved to `.mock-pos.json` and `.mock-phone.json` (both gitignored).

Block or unblock a store (using `ADMIN_TOKEN` from your `.dev.vars`):

```sh
curl -X POST http://localhost:8787/v1/admin/block \
  -H "Authorization: Bearer <ADMIN_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"store_id":"<store_id>","blocked":true}'
```

### Verification

```sh
npm run typecheck   # tsc --noEmit
npm test            # vitest run (Workers runtime, short liveness windows in vitest.config.ts)
npm run gen-vectors # regenerate shared/test-vectors.json
```

## Configuration & secrets

| Name | Where | Purpose |
| --- | --- | --- |
| `STORE_ID_SECRET` | Secret (`.dev.vars` / `wrangler secret put`) | HMAC key for stateless `store_id` MACs. Rotating it invalidates all existing store ids. |
| `ADMIN_TOKEN` | Secret (optional) | Bearer token for `POST /v1/admin/block` (returns 404 when unset). |
| `MIN_POS_PROTO`, `MIN_APP_PROTO` | `[vars]` in `wrangler.toml` | Minimum wire protocol integers; lower versions get `426` / WS `4426`. |
| `MIN_POS_VERSION`, `MIN_APP_VERSION` | `[vars]` in `wrangler.toml` | Minimum version strings included in `426` responses. |
| `APP_ORIGINS` | `[vars]` in `wrangler.toml` | Comma-separated CORS allow-list for native app shells (no wildcard). |
| `ENROLL_DAILY_CAP_DEFAULT` | `[vars]` in `wrangler.toml` | Fallback daily new-store enrolment cap (overridable live in D1 `settings`). |
| `OFFLINE_AFTER_MS`, `POS_REPLY_TIMEOUT_MS`, `CONNECT_THROTTLE_MS` | `[vars]` in `wrangler.toml` | Socket liveness, POS reply timeout, and reconnect throttle windows (ms). |
| `PAIR_TTL_MS`, `ATTEMPT_DEADLINE_MS`, `FINISH_POLL_MS` | `[vars]` in `wrangler.toml` | Pairing code lifetime, attempt deadline, and `finish` long-poll window (ms). |

Live operator setting in D1 (takes effect without redeploying):

```sql
INSERT OR REPLACE INTO settings (k, v) VALUES ('enroll_daily_cap', '1000');
```

## Self-hosting & production deployment

FloConnect runs on Cloudflare Workers with SQLite Durable Objects (available on both Workers Free and Workers Paid; the production cost estimate in [docs/design.md](docs/design.md) assumes Workers Paid). Keep `wrangler.toml` clean in this public repository by putting your real `database_id` and custom `routes` in a local gitignored `wrangler.production.toml`:

1. Copy the template config:
   ```sh
   cp wrangler.toml wrangler.production.toml
   ```
2. Create your D1 database and put its `database_id` into `wrangler.production.toml`:
   ```sh
   npx wrangler d1 create floconnect
   ```
3. Apply migrations to the remote D1 database:
   ```sh
   npx wrangler d1 migrations apply floconnect --remote -c wrangler.production.toml
   ```
4. Set required secrets (generate each with `openssl rand -base64 32`):
   ```sh
   npx wrangler secret put STORE_ID_SECRET -c wrangler.production.toml
   npx wrangler secret put ADMIN_TOKEN -c wrangler.production.toml
   ```
5. Uncomment and configure `routes` (and review `APP_ORIGINS` - remove `http://localhost` if you only serve native Capacitor shells) in `wrangler.production.toml`, then deploy:
   ```sh
   npx wrangler deploy -c wrangler.production.toml
   ```
6. Configure edge & billing protections in the Cloudflare dashboard:
   - **WAF rate-limiting rule (Free plan):** path starts with `/api/pairing/`, **10 requests per 10 s per IP**, 10 s block (`429`).
   - **Observability:** keep Workers Logs request-body capture **off**; never log tokens or report payloads.
   - **Cost control:** set a Durable Objects spending limit and a billing alert. There are no DO alarms or timers, the POS sends one text `ping` every 30 s (auto-responded without waking the DO), and reconnects are throttled.
7. Point FloCafe and RevFlo at your origin under **Settings -> Advanced -> Server URL** (credentials are bound to the origin that minted them).

## Security notes

Never commit `.dev.vars`, `wrangler.production.toml`, secrets, real D1 database IDs, or Cloudflare account IDs. The `database_id` in `wrangler.toml` is an all-zeros placeholder.
