# ADR 0001: Rust + Axum + SQLite, one binary, one file

Status: accepted (initial architecture)

## Context

ProNet needs a backend a single operator can run cheaply: device
registration, subscription state, config distribution, node usage
accounting, revocation propagation and an admin panel API. Expected
initial scale is small (one VPS, roughly a hundred users), operated by
one person, with correctness of usage accounting and revocation mattering
more than horizontal scale.

## Decision

- **Rust + Axum + Tokio**, one static binary. No runtime dependencies to
  babysit on the VPS; strong typing around the accounting transactions.
- **SQLite via sqlx**, single file, WAL mode, migrations in the repo and
  applied on startup. Zero-config, trivially backed up (copy the file),
  and transactions (`BEGIN IMMEDIATE`) serialize counter reports so cap
  accounting has no lost updates.
- **Schema kept Postgres-ready**: TEXT/INTEGER only, no SQLite-only
  types, so a later move is a port, not a redesign.
- **Plain HTTP in the binary, TLS at a reverse proxy** (Caddy/nginx) on
  a custom domain. Certificate management belongs to the proxy.
- **Device-first, anonymous users.** No email/password accounts; a
  device registers and gets a token. Usage comes from node counters,
  never from app self-reports.
- **Polling changes feed with acknowledgement** for revocation
  propagation instead of push: nodes poll every 30-60 s, apply in
  order, ack. Eventual consistency of about one poll interval is
  accepted and documented; the device API refuses immediately.

## Consequences

- Single-instance by design. Rate limits are persisted in the database
  so restarts do not reset them and instances sharing one database
  share buckets; truly separate instances would need Postgres/Redis
  (see ROADMAP).
- SQLite write serialization is a feature for accounting correctness at
  this scale and the first thing to revisit if write load grows.
- The admin panel is a static page talking to this API; there is no
  server-side rendering or cookie session (Bearer tokens only, so no
  CSRF surface).
