# Roadmap

Honest status first: backend and admin panel are implemented and tested
locally, the panel preview is live in demo mode, and the backend is
**not deployed yet** and not connected to real VPN nodes. Version stays
1.0.0 while in testing. There is no payment or sales system and none is
planned.

## Done

- Device-first anonymous registration, subscription state/dates, daily
  cap (UTC day), base64 + JSON config feed.
- Node counter accounting: cumulative counters with epoch/sequence,
  idempotent `report_id`, raw reports separate from daily aggregation,
  reconciliation endpoint, clock-skew flagging with clamping.
- Revocation propagation: monotonic changes feed with node
  acknowledgement; device API refuses immediately.
- Device token rotation/revocation (admin and self-service), per-node
  keys with rotation.
- Admin panel: dashboard stats, users/devices, configs, nodes with
  health score, usage, audit log, settings; Persian RTL + English.
- RBAC roles (admin / support / viewer) with secret surfaces restricted
  to `admin`; audit log with actor IP/User-Agent, including failed
  logins.
- Separate per-surface rate limits, persisted in the database (survive
  restarts; shared by instances on the same database).
- Minimal public health endpoint, Docker healthcheck, structured JSON
  logs (`LOG_FORMAT=json`), OpenAPI document served by the binary.
- CI definition (fmt, clippy `-D warnings`, tests, `cargo audit`) and
  Dependabot config — see the README for the CI activation status.

## Next

1. **Deploy**: one VPS, domain + TLS reverse proxy, persistent SQLite
   file with backups.
2. **Node agent**: the process on each Xray node that reports counters,
   polls the changes feed, acks, and heartbeats.
3. **Wire the Android app** to this API (registration, subscription
   feed, token storage/rotation).
4. **Real-node end-to-end test**: usage reporting, counter reset,
   revoke/renew against a live Xray node.
5. Activate CI on GitHub (needs the Workflows permission; see README).

## Later / when scale demands it

- Config versioning and gradual rollout (canary) to nodes.
- Device session history, subscription timeline, admin audit search.
- Node command queue; health-score-based node selection for clients.
- API metrics (request/error rates) for the panel.
- Split device access/refresh tokens.
- PostgreSQL migration if a single SQLite file stops being enough: the
  schema is kept Postgres-ready, but the move also means replacing the
  SQLite-specific bits (`BEGIN IMMEDIATE`, `last_insert_rowid`, upsert
  syntax) and re-testing the accounting transactions. Rate limits would
  move to the shared database or Redis at the same time if the API ever
  runs as multiple instances against separate databases.
- HTTP/2 is available from the TLS reverse proxy; HTTP/3 only if the
  proxy and clients justify it.

## Explicitly not planned

- Payments, sales, activation codes, revenue reporting.
- Email/password user accounts (device-first by design).
- Argon2/bcrypt for device/node/session tokens — see
  `docs/adr/0002-token-hashing.md` for why SHA-256 is correct there.
