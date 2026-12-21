# ProNet Server

Backend API for [ProNet](https://github.com/MrtinMlr/pronet), the free and
open-source VPN client. This repository is the server side only: the API the
app talks to today and the admin panel will talk to later. The client app and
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
- **Revocations propagate to nodes by polling.** Every subscription/device
  change appends to a monotonic changes feed; nodes poll
  `GET /api/v1/nodes/{id}/changes?cursor=...` (recommended every 30-60 s)
  and apply changes in order. Propagation is eventually consistent (about
  one poll interval); an offline node catches up from its cursor on
  reconnect. The device API itself refuses revoked/over-cap subscriptions
  immediately.
- **Device tokens can be revoked and rotated** (admin, or self-service with
  the current token); rotation/revocation kills the old token immediately.
  A `device_id` alone never authenticates, and a device token can only act
  on its own device.
- **Subscriptions have explicit start/end dates.** Renew/revoke/activate/
  cap changes are single transactions that also append the node change and
  an audit-log row.
- **Admin audit log.** Who did what to which target, when — with no
  tokens, keys, passwords or config links in the details.
- **Separate rate limits** for the user, device, node and admin surfaces,
  each env-configurable.
- **Secrets are hashed at rest.** Device tokens, node keys and admin session
  tokens are stored only as SHA-256 hashes and shown exactly once. Config
  share links are only served to authenticated devices with an active,
  in-cap subscription, or to an authenticated admin.
- **Panel-ready API.** All admin operations the future panel needs already
  exist under `/api/v1/admin/*`. The panel UI itself is a later phase.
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
| `ADMIN_USERNAME` | — | Admin bootstrap username |
| `ADMIN_PASSWORD` | — | Admin bootstrap password (Argon2id-hashed at rest) |
| `MAX_DEVICES_PER_USER` | `5` | Device limit per user |
| `RATE_LIMIT_USER_PER_MINUTE` | `60` | User surface (registration), per identity/min |
| `RATE_LIMIT_DEVICE_PER_MINUTE` | `240` | Device surface (`/me`, `/subscription`, self-service) |
| `RATE_LIMIT_NODE_PER_MINUTE` | `600` | Node surface (usage, heartbeat, changes) |
| `RATE_LIMIT_ADMIN_PER_MINUTE` | `120` | Admin surface (login + `/admin/*`) |
| `RATE_LIMIT_PER_MINUTE` | — | Legacy alias for the user-surface limit |

Migrations live in `migrations/` (`0001_init.sql`, `0002_counter_model.sql`)
and run automatically on startup via sqlx; there is no separate migrate
step. The database file is created if missing.

## API

Full endpoint reference: [API.md](API.md). All routes are under `/api/v1`.
Errors are structured: `{ "error": { "code": "...", "message": "..." } }`.

## Tests

```bash
cargo test
```

20 integration tests against a real SQLite temp-file database cover:
device registration and limits; subscription auth and base64 feed; counter
usage (duplicate counted once, out-of-order and stale-epoch reports
ignored, node restart with a new epoch, concurrent duplicate and
near-cap reports counted exactly with cap enforcement); revoked
subscriptions getting no new access; renew setting explicit dates and cap;
device isolation and `device_id` alone never authenticating; token
rotation invalidating the old token; admin/self device revocation;
revocation cursor polling including offline catch-up; wrong node
credentials; the secret-free admin audit log; and separate rate-limit
buckets per surface.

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

Backend implemented and tested (20/20 integration tests passing), **not
deployed** and **not yet connected to real VPN nodes** — no node agent
reports to it yet, and the Android app is not wired to it. Version stays
1.0.0 while in testing. Remaining phases: VPS deployment with domain +
TLS, admin panel UI (planned, on this same API), node agent, and wiring
the Android app to this API. VPN nodes themselves are separate
infrastructure.

CI: **pending.** A GitHub Actions workflow (`.github/workflows/ci.yml`,
`cargo test`) is prepared locally, but the GitHub App used for pushes does
not have the Workflows permission, so the workflow file is not in this
repository yet and CI does not run. It will be added once that permission
is enabled; until then `cargo test` locally is the test gate.

## License

GPL-3.0, same as the ProNet client. See [LICENSE](LICENSE).
