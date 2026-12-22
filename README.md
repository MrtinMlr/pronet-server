# ProNet Server

Backend API for [ProNet](https://github.com/MrtinMlr/pronet), the free and
open-source VPN client. This repository is the server side only: the API the
app and the admin panel talk to. **Admin panel preview (demo mode until
this backend is deployed):** https://mrtinmlr.github.io/pronet-server/ The client app and
its design preview live in the client repository.

## Architecture

```
ProNet Android App
        |  HTTPS, Bearer device token
        v
pronet-server (this repo, Rust + Axum)
        |  SQLite (single file, migrations in repo)
        v
users / devices / configs / nodes / usage

VPN nodes (Xray, separate infrastructure)
        |  HTTPS, node key, idempotent usage reports
        v
pronet-server
```

Key decisions:

- **Rust + Axum + Tokio.** One small static binary on any cheap VPS.
- **SQLite via sqlx.** Zero-config single-file database; schema is kept
  Postgres-ready if scale ever requires it.
- **Device-first, anonymous users.** No email or account required. A device
  registers and receives a token; more devices can link to the same user up
  to a configurable limit.
- **Usage comes from VPN node counters, never from app reports.** Nodes
  report cumulative counters with an epoch (increases on restart) and a
  sequence; the backend diffs them against stored counter state in one
  transaction. Duplicate retries (`report_id`), out-of-order reports and
  stale pre-restart reports are acknowledged without double-counting, and
  a restart (new epoch) counts from zero. Raw reports are stored separate
  from the daily aggregation.
- **Revocations propagate to nodes by polling, with acknowledgement.**
  Every subscription/device change appends to a monotonic changes feed
  (the outbox); nodes poll `GET /api/v1/nodes/{id}/changes?cursor=...`
  (recommended every 30-60 s), apply changes in order, then
  `POST /api/v1/nodes/{id}/changes/ack`. Fetching is not applying: the
  recorded ack cursor is what the panel shows as pending changes per
  node. Propagation is eventually consistent (about one poll interval);
  an offline node catches up from its cursor on reconnect. The device
  API itself refuses revoked/over-cap subscriptions immediately.
- **Daily cap day is the UTC day, everywhere.** `day_start` is UTC
  midnight in the aggregation, in `/me` and in the cap check — one
  definition, no per-service timezone drift. Traffic is attributed to
  the UTC day the report period ended; a node clock running into the
  future is clamped to server time so traffic cannot be booked into a
  future day to dodge today's cap, while old timestamps are honoured
  for offline backfill. **Overshoot policy:** nodes should report
  counters every 60 s; the cap is enforced on subscription fetch and by
  nodes applying the changes feed, so worst-case overshoot is roughly
  one report interval plus one poll interval of traffic. That bound is
  accepted for a free 1 GiB/day limit; it is not a billing-grade cutoff.
- **Reconciliation.** `GET /api/v1/admin/usage/reconciliation` recomputes
  daily totals from the raw applied counter reports and diffs them
  against the `daily_usage` aggregation, so drift is visible instead of
  silently wrong. (Rows backfilled from the v1 delta ledger predate raw
  reports and will show as mismatches on upgraded databases.)
- **Device tokens can be revoked and rotated** (admin, or self-service with
  the current token); rotation/revocation kills the old token immediately.
  A `device_id` alone never authenticates, and a device token can only act
  on its own device.
- **Subscriptions have explicit start/end dates.** Renew/revoke/activate/
  cap changes are single transactions that also append the node change and
  an audit-log row.
- **Admin audit log.** Who did what to which target, when, from which
  IP and User-Agent — with no tokens, keys, passwords or config links in
  the details. Failed admin logins are logged too. The IP is the TCP
  peer; `X-Forwarded-For` is honoured only with `TRUST_PROXY_HEADERS=1`
  (only behind a proxy that overwrites the header).
- **RBAC roles.** Panel accounts are `admin`, `support` or `viewer`.
  Only `admin` reads config share links, manages nodes/keys or reads the
  audit log; `support` runs user/device operations (renew, revoke, cap,
  device revoke/rotate) and reads operational data; `viewer` is
  read-only. Neither lower role ever receives share links or node keys.
  Bootstrap with `ADMIN_*`, `SUPPORT_*` and `VIEWER_*` env pairs.
- **Separate rate limits** for the user, device, node and admin surfaces,
  each env-configurable.
- **Secrets are hashed at rest.** Device tokens, node keys and admin session
  tokens are stored only as SHA-256 hashes and shown exactly once; admin
  passwords use Argon2id. The split is deliberate: tokens are 256-bit
  random values (nothing to brute-force, and a fast hash keeps auth an
  indexed lookup), passwords are low-entropy human secrets. See
  `docs/adr/0002-token-hashing.md`. Config share links are only served
  to authenticated devices with an active, in-cap subscription, or to
  the `admin` role.
- **Admin panel built.** The panel UI (dashboard, users/devices, configs,
  nodes, usage, audit log, settings) lives in `panel/` and is published
  from `docs/` at https://mrtinmlr.github.io/pronet-server/ — demo mode
  with labeled sample data until this backend is deployed. It has a
  grouped, collapsible sidebar, a Ctrl+K command palette, sortable and
  paginated tables, skeleton/empty/error states and Persian RTL +
  English in light/dark/system themes. Dashboard counters come from
  `GET /api/v1/admin/stats` (subscription-state tallies, online devices
  and nodes, traffic totals, pending node changes, cap alerts); API
  error rate is not measured by the backend and the panel says so.
  There is no finance, revenue, sales or payment section. Panel
  accounts have RBAC roles (admin/support/viewer, above); the panel
  hides secret surfaces for lower roles and the backend enforces it.
  Every admin action is audit-logged with IP/User-Agent. Node rows show
  last heartbeat, last usage report, pending (unacked) changes,
  config-version drift and a health score (0-100 from heartbeat
  freshness, ack lag, drift and report recency; `null` for a node never
  seen), and node keys can be rotated from the panel.
- **Node identity is per-node and rotatable.** Each node has its own key
  (hashed at rest, shown once); `POST /api/v1/admin/nodes/{id}/rotate-key`
  kills the old key immediately. Knowing a `node_id` alone authenticates
  nothing. Replay of a usage report is neutralised by `report_id`
  idempotency plus epoch/sequence ordering. **TLS is mandatory in
  deployment**: the binary serves plain HTTP and must sit behind a TLS
  reverse proxy (Caddy/nginx) on a custom domain; node keys and device
  tokens must never cross the network unencrypted.
- **Rate limits are persisted in the database** (per surface, per
  identity: IP plus hashed credential), so restarts do not reset them
  and instances sharing one database share buckets. If the API is ever
  scaled to multiple instances on separate databases, limits must move
  to a shared layer (the shared database or Redis).
- **Minimal health endpoint, structured logs.** `GET /api/v1/health`
  returns only `{"status":"ok"}` (503 when the database does not
  answer) — no version or environment fingerprint. The Docker image
  healthchecks it via `pronet-server healthcheck`. `LOG_FORMAT=json`
  switches tracing output to structured JSON for log aggregators;
  tokens and share links are never logged (request paths carry ids
  only, credentials travel in headers).
- **No payment or sales.** Subscriptions have state (active / expired /
  revoked), expiry and a daily cap (1 GiB by default), managed by the admin.
  There is no checkout, activation-code selling or payment integration.

## Run locally

Requirements: Rust stable (1.80+).

```bash
cp .env.example .env   # then edit values
export $(grep -v '^#' .env | xargs)
cargo run --release
curl http://127.0.0.1:8080/api/v1/health
```

Without `ADMIN_USERNAME` / `ADMIN_PASSWORD` the server still runs, but admin
login is disabled. The database file and migrations are created automatically
on first start.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | `sqlite://pronet.db` | SQLite database URL |
| `BIND_ADDR` | `0.0.0.0:8080` | Listen address |
| `ADMIN_USERNAME` | — | Admin bootstrap username (full `admin` role) |
| `ADMIN_PASSWORD` | — | Admin bootstrap password (Argon2id-hashed at rest) |
| `SUPPORT_USERNAME` / `SUPPORT_PASSWORD` | — | Optional `support` role account |
| `VIEWER_USERNAME` / `VIEWER_PASSWORD` | — | Optional `viewer` role account |
| `LOG_FORMAT` | — | `json` for structured JSON logs |
| `CLOCK_SKEW_TOLERANCE_SECS` | `300` | Node clock drift before usage reports are flagged |
| `TRUST_PROXY_HEADERS` | — | `1` to take the audit IP from `X-Forwarded-For` (proxy must overwrite it) |
| `MAX_DEVICES_PER_USER` | `5` | Device limit per user |
| `RATE_LIMIT_USER_PER_MINUTE` | `60` | User surface (registration), per identity/min |
| `RATE_LIMIT_DEVICE_PER_MINUTE` | `240` | Device surface (`/me`, `/subscription`, self-service) |
| `RATE_LIMIT_NODE_PER_MINUTE` | `600` | Node surface (usage, heartbeat, changes) |
| `RATE_LIMIT_ADMIN_PER_MINUTE` | `120` | Admin surface (login + `/admin/*`) |
| `RATE_LIMIT_PER_MINUTE` | — | Legacy alias for the user-surface limit |

Migrations live in `migrations/` (`0001_init.sql`, `0002_counter_model.sql`,
`0003_node_ops.sql`, `0004_rate_limits.sql`, `0005_rbac_audit_indexes.sql`)
and run automatically on startup via sqlx; there is no separate migrate
step. The database file is created if missing.

## API

Full endpoint reference: [API.md](API.md); machine-readable
[OpenAPI document](openapi.yaml), also served by the binary at
`GET /api/v1/openapi.yaml`. All routes are under `/api/v1`.
Errors are structured: `{ "error": { "code": "...", "message": "..." } }`.
See also [CONTRIBUTING.md](CONTRIBUTING.md), [ROADMAP.md](ROADMAP.md),
[SECURITY.md](SECURITY.md) and the ADRs in `docs/adr/`.

## Tests

```bash
cargo test
```

30 integration tests against a real SQLite temp-file database cover:
device registration and limits; subscription auth and base64 feed; counter
usage (duplicate counted once, out-of-order and stale-epoch reports
ignored, node restart with a new epoch, concurrent duplicate and
near-cap reports counted exactly with cap enforcement); revoked
subscriptions getting no new access; renew setting explicit dates and cap;
device isolation and `device_id` alone never authenticating; token
rotation invalidating the old token; admin/self device revocation;
revocation cursor polling including offline catch-up; wrong node
credentials; the secret-free admin audit log; separate rate-limit
buckets per surface; node change-ack with pending-count and
config-drift visibility; node key rotation killing the old key;
reconciliation plus future-clock clamping; RBAC roles (viewer read-only,
support without secrets); audit IP/User-Agent including failed logins
and `X-Forwarded-For` trust; clock-skew flagging; node health score;
minimal health response; and the served OpenAPI document. Test status honesty: these
are **locally run** tests. They are reproducible (`cargo test`, pinned
`Cargo.lock`), but no CI run has verified them yet — see CI below.

## Deploy on a VPS (outline)

1. Build: `cargo build --release` (or use the included `Dockerfile` /
   `docker-compose.yml`).
2. Run behind a TLS reverse proxy (Caddy or nginx) on a custom domain.
   The app must only ever talk HTTPS to this API.
3. Set a strong `ADMIN_PASSWORD`, keep the SQLite file on persistent disk,
   and back it up (it is a single file).
4. Create nodes via the admin API and put each node key on its VPN node;
   the node agent reports usage counters to `/api/v1/nodes/{id}/usage`.

## Status

Backend and admin panel implemented and tested (30/30 integration tests
passing locally), panel preview live in demo mode, backend **not
deployed** and **not yet connected to real VPN nodes** — no node agent
reports to it yet, and the Android app is not wired to it. Version stays
1.0.0 while in testing. Remaining phases: VPS deployment with domain +
TLS, node agent, wiring the Android app to this API, and a real-node
end-to-end test (usage reporting, counter reset, revoke/renew on a live
Xray node). VPN nodes themselves are separate infrastructure.

Roadmap (not built, not faked): config versioning and gradual rollout,
device session history, admin audit search, subscription timeline, node
command queue, API metrics, and splitting device access/refresh tokens.
Full list in [ROADMAP.md](ROADMAP.md).

CI: **pending, and not claimed.** A GitHub Actions workflow is prepared
locally (`.github/workflows/ci.yml`: `cargo fmt --check`, clippy with
`-D warnings`, `cargo test --locked`, `cargo audit`; Dependabot config
in `.github/dependabot.yml`), but the GitHub App used for
pushes does not have the Workflows permission, so the file is not in
this repository and CI does not run. To enable it, the repo owner either
grants the app the Workflows permission, or adds the file once via the
GitHub web UI (Add file -> `.github/workflows/ci.yml`) with the prepared
contents. Until then `cargo test` locally is the only test gate.

## License

GPL-3.0, same as the ProNet client. See [LICENSE](LICENSE).
