# Contributing to ProNet Server

Thanks for helping. This repo is the Rust backend (Axum + SQLite) and the
admin panel (`panel/`, published from `docs/`). The Android client lives
in its own repository.

## Development setup

Requirements: Rust stable (1.80+).

```bash
cp .env.example .env   # then edit values
export $(grep -v '^#' .env | xargs)
cargo run --release
curl http://127.0.0.1:8080/api/v1/health
```

The database file and migrations are created automatically on first
start. Without `ADMIN_USERNAME` / `ADMIN_PASSWORD` the server still runs,
but admin login is disabled.

## Before you open a PR

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

These are exactly the CI gates (plus `cargo audit`). Tests are
integration tests against a real SQLite temp-file database — no mocks of
the database or the HTTP layer. New behaviour needs a test in
`tests/api.rs`.

## Ground rules

- **No payment or sales features.** Subscriptions have state, expiry and
  a daily cap, managed by admins. There is no checkout, activation-code
  selling or payment integration, and PRs adding one will be declined.
- **Secrets never leave their surface.** Config share links go only to
  authenticated devices with an active, in-cap subscription, or to the
  `admin` role. Node keys and tokens are shown exactly once and stored
  only as hashes. Nothing secret goes into logs, audit details, change
  payloads or error messages.
- **Migrations are append-only.** Add a new numbered file in
  `migrations/`; never edit a migration that has shipped. Keep the
  schema Postgres-ready (TEXT/INTEGER, no SQLite-only types).
- **API changes update the docs in the same PR:** `API.md` and
  `openapi.yaml` (served at `/api/v1/openapi.yaml`) must match the
  routes in `src/lib.rs`.
- **Panel changes go in `panel/index.html`, then copy it to
  `docs/index.html`** (the published copy). Keep the two identical.
  Demo-mode sample data must stay labelled as sample data; never present
  invented numbers as real backend data.
- **Version stays 1.0.0** while the project is in testing, unless the
  maintainer says otherwise.
- Commit messages say what changed and why.

## Architecture decisions

Significant choices are recorded in `docs/adr/`. If your PR makes a
decision future contributors would otherwise re-litigate (storage,
hashing, auth model, accounting), add an ADR with it.

## Security issues

Do not open a public issue for a vulnerability. See
[SECURITY.md](SECURITY.md).
