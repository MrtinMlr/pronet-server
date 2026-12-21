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
- **Usage comes from VPN node counters, never from app reports.** Nodes send
  idempotent usage reports (`report_id` is the dedupe key), so retries and
  offline backfill never double-count.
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
| `RATE_LIMIT_PER_MINUTE` | `120` | Per-IP limit on register / login / subscription |

## API

Full endpoint reference: [API.md](API.md). All routes are under `/api/v1`.
Errors are structured: `{ "error": { "code": "...", "message": "..." } }`.

## Tests

```bash
cargo test
```

Integration tests cover device registration and limits, subscription auth,
cap / expiry / revoke enforcement, idempotent node usage, admin authorization
and rate limiting.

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

Backend skeleton v1: runnable and tested, not yet deployed. Remaining phases:
VPS deployment with domain + TLS, admin panel UI, node agent, and wiring the
Android app to this API.

## License

GPL-3.0, same as the ProNet client. See [LICENSE](LICENSE).
