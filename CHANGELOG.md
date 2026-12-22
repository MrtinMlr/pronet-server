# Changelog

All notable changes to ProNet Server. The version stays 1.0.0 while the
project is in testing and undeployed; entries are grouped by round of
work instead of releases until the first real deployment.

## Unreleased

### Added
- RBAC roles for panel accounts: `admin` (everything, including config
  share links, node keys and the audit log), `support` (user/device
  operations, no secrets), `viewer` (read-only operational data).
  Bootstrap via `SUPPORT_USERNAME`/`SUPPORT_PASSWORD` and
  `VIEWER_USERNAME`/`VIEWER_PASSWORD`; login returns the role.
- Audit log records actor IP and User-Agent (migration 0005), including
  failed admin logins. `X-Forwarded-For` is honoured only with
  `TRUST_PROXY_HEADERS=1`.
- Node health score (0-100, `null` when never seen) in the node list
  and at `GET /api/v1/admin/nodes/{id}/health`; shown in the panel.
- Clock-skew reporting on usage reports: `server_time`,
  `clock_skew_seconds`, `clock_skew_exceeded` (tolerance via
  `CLOCK_SKEW_TOLERANCE_SECS`, default 300). Attribution still clamps to
  server time, never a future day.
- OpenAPI 3.1 document (`openapi.yaml`), served at
  `/api/v1/openapi.yaml`.
- Structured JSON logs with `LOG_FORMAT=json`.
- Docker/Compose healthcheck via the new `pronet-server healthcheck`
  subcommand (no curl needed in the image).
- Dependabot (cargo + GitHub Actions), `cargo audit` CI job, issue/PR
  templates, CONTRIBUTING, ROADMAP, SECURITY and ADRs.

### Changed
- `GET /api/v1/health` is minimal: `{"status":"ok"}` (503
  `{"status":"error"}` when the database does not answer). It no longer
  discloses service name or version.
- Indexes for panel/auth query shapes (migration 0005).

### Earlier rounds
- Counter-based node usage accounting with epoch/sequence, idempotent
  reports, raw/daily separation and reconciliation; changes feed with
  node acknowledgement; device/node credential rotation; admin stats;
  database-persisted per-surface rate limits; admin panel with demo
  mode. See the README architecture section and `docs/adr/`.
