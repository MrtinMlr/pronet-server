# ProNet Server API v1

Base path: `/api/v1`. JSON bodies unless noted. Timestamps are unix seconds
(UTC). Errors: `{ "error": { "code": string, "message": string } }`.

Auth types:

- **Device**: `Authorization: Bearer <device_token>` (from registration).
  A `device_id` alone never authenticates; only the token does.
- **Admin**: `Authorization: Bearer <admin_token>` (from admin login).
  Accounts have roles: `admin` (everything, including config share
  links, node keys and the audit log), `support` (user/device
  operations and operational reads, no secrets), `viewer` (read-only
  operational data, no secrets). Role violations return
  `403 forbidden_role`. Machine-readable spec: `openapi.yaml`, served
  at `GET /openapi.yaml`.
- **Node**: `X-Node-Key: <node_key>` header.

Rate limits are separate buckets per surface (user / device / node / admin),
each per identity per minute and env-configurable; exceeding one returns
`429 rate_limited` and does not affect the other surfaces.

## Public / device

### `GET /health`
No auth. Minimal by design: `{ "status": "ok" }`, or
`503 { "status": "error" }` when the database does not answer. No
version or environment details.

### `POST /devices/register`
User rate-limit bucket. Body: `{ "name"?: string, "platform"?: string }`.
Without auth: creates a new anonymous user + device (subscription start
date = now, no end date, 1 GiB/day cap).
With a valid device token: links the new device to the same user
(`403 device_limit` when the per-user limit is reached).
Returns `201 { "user_id", "device_id", "device_token" }`.
The token is shown once; only its hash is stored.

### `GET /me`
Device auth. User, device and subscription state:
`{ "user_id", "device_id", "subscription": { "state": "active|expired|revoked",
"subscription_starts_at", "subscription_ends_at", "expires_at",
"daily_cap_bytes", "used_today_bytes" } }`.
`used_today_bytes` comes from the daily aggregation of node counter deltas
(UTC day).

### `GET /subscription`
Device auth. The config feed the app imports.
Default response: `text/plain`, standard base64 subscription (share links,
one per line), with a `Subscription-Userinfo` header.
`?format=json` returns `{ "configs": [...], "used_today_bytes",
"daily_cap_bytes", "subscription_starts_at", "subscription_ends_at",
"expires_at" }`.
Refusals: `403 subscription_revoked`, `403 subscription_expired`,
`403 daily_cap_exceeded`. A revoked or over-cap subscription gets no new
configs here; already-imported configs on nodes are cut off via the node
changes feed below.

### Device self-service (own device only)
A device token can only read/act on its own `device_id`; any other id
returns `403 device_isolation`.

- `GET /devices/{id}` — own device metadata (never the token).
- `POST /devices/{id}/rotate-token` — rotate own token using the current
  token. Returns `{ "device_id", "device_token" }` once; the old token
  stops working immediately.
- `POST /devices/{id}/revoke` — revoke own device. The token can never
  authenticate again. Returns `{ "ok": true, "change_id" }`.

## Nodes

### `POST /nodes/{id}/usage`
Node auth. Counter-based usage report. The node reports **cumulative**
counters; the backend computes the delta against the stored counter state
for (node, user), in one transaction:
```json
{
  "report_id": "unique-per-report string",
  "user_id": "usr_...",
  "device_id": "dev_... (optional, must belong to the user)",
  "counter_epoch": 1797860000,
  "counter_sequence": 42,
  "cumulative_uplink_bytes": 123456,
  "cumulative_downlink_bytes": 789012,
  "period_end": 1797860060
}
```
- `counter_epoch` must increase on every node restart (e.g. boot timestamp
  or a persistent boot counter). A newer epoch means counters restarted
  from zero, so the delta is the new cumulative value.
- `counter_sequence` is monotonic within one epoch. An older/equal
  sequence in the same epoch is out-of-order: stored raw, acknowledged,
  no delta. A report from an older epoch is stale the same way.
- Re-sending the same `report_id` is an idempotent retry:
  `"duplicate": true`, counted once.
- Raw reports are stored separately (`raw_counter_reports`) from the daily
  aggregation (`daily_usage`); accepted deltas update counter state, daily
  aggregation and the delta ledger atomically. Concurrent reports
  serialize, so cap accounting has no lost updates.

Returns `{ "accepted": true, "duplicate": false, "applied": true,
"reason": "applied|duplicate|out_of_order|stale_epoch",
"delta_uplink_bytes": n, "delta_downlink_bytes": n, "server_time": ...,
"clock_skew_seconds": n, "clock_skew_exceeded": bool }`.
`clock_skew_seconds` is `period_end` minus server time; drift beyond
the tolerance (`CLOCK_SKEW_TOLERANCE_SECS`, default 300) sets
`clock_skew_exceeded` so a broken node clock is visible instead of
silently clamped. Traffic is always attributed clamped to server time,
never booked into a future day; nodes should sync against
`server_time` (also returned by heartbeat/changes).
Unknown `user_id` → `404 user_not_found`; a `device_id` of another user →
`400 device_mismatch`; negative values → `400 invalid_usage`.

### `POST /nodes/{id}/changes/ack`
Body `{ "cursor": <highest change id applied> }`. Records the node's
acknowledgement (monotonic); the panel derives pending changes from it.

### `POST /nodes/{id}/heartbeat`
Optional body `{ "applied_config_version": <int>, "ack_cursor": <int> }`;
response includes `expected_config_version` so the node/panel can flag
config drift. Node auth. Updates node `last_seen_at`.
Returns `{ "ok": true, "server_time": ..., "expected_config_version": ... }`.

### `GET /nodes/{id}/changes?cursor=<id>&limit=<n>`
### `GET /nodes/{id}/revocations?cursor=<id>&limit=<n>` (alias)
Node auth. Revocation/subscription change feed with a monotonic cursor.
Start with `cursor=0`, apply changes in order, ack via `POST /nodes/{id}/changes/ack`,
then store `next_cursor` and poll with it. `limit` defaults to 100 (max 500).
```json
{
  "changes": [
    { "id": 17, "kind": "subscription_revoked", "user_id": "usr_...",
      "device_id": null,
      "payload": { "user_id": "usr_...", "state": "revoked",
                   "daily_cap_bytes": 1073741824,
                   "subscription_starts_at": 1797000000,
                   "subscription_ends_at": null },
      "created_at": 1797860100 }
  ],
  "next_cursor": 17,
  "server_time": 1797860120
}
```
Kinds: `subscription_revoked`, `subscription_renewed`,
`subscription_activated`, `cap_changed`, `device_revoked`,
`device_token_rotated`. Payloads never contain tokens, keys or share links.

**Propagation timing (eventual consistency):** a revocation is committed
immediately in the backend (the device API refuses new configs at once),
but a node only learns about it on its next poll. Recommended poll
interval: **every 30–60 seconds**, so worst-case node-side propagation is
about one interval. A node that was offline catches up from its stored
cursor on reconnect and receives every missed change in order; it should
poll once at startup before accepting traffic.

## Admin (panel-ready)

Every admin mutation (and device self-service rotation/revocation) is
written to the audit log in the same transaction as the change itself,
with the actor's IP and User-Agent. Role requirements are noted per
endpoint; unmarked admin reads are open to all three roles.

### `POST /admin/login`
Admin rate-limit bucket. Body `{ "username", "password" }`.
Returns `{ "admin_token", "expires_at", "username", "role" }` (12 h
session). `401 invalid_credentials` otherwise; failed attempts are
audit-logged with IP/User-Agent.

### Dashboard stats
- `GET /admin/stats` — aggregate counters for the panel dashboard:
  user totals by subscription state (active / expired / revoked), device
  totals with online count (seen in the last 15 minutes), node
  online/stale/offline counts plus total pending (unacked) changes,
  config totals, traffic totals (today / last 30 days / all time) and
  the number of users at or above 80% of today's cap. Counts only;
  there is no revenue or payment data in this system.

### Configs (admin role only — share links are secrets)
- `GET /admin/configs` — list all configs (including share links).
- `POST /admin/configs` — create. Body:
  `{ "name", "protocol": "vless|vmess|trojan|ss|wireguard|hysteria2",
     "share_link", "country"?, "city"?, "enabled"?, "sort_order"? }`.
  The share link scheme must match the protocol (`400 invalid_config`).
- `PUT /admin/configs/{id}` — replace a config (same body).
- `DELETE /admin/configs/{id}` — delete a config.

### Users / subscriptions (mutations: support or admin)
- `GET /admin/users` — users with state, explicit subscription start/end
  dates, cap, today's usage, device count.
- `POST /admin/users/{id}/renew` — body `{ "days": 1..3650,
  "daily_cap_bytes"?: >= 0 }`. Atomic (single transaction): reactivates,
  stores explicit start/end dates and the optional new cap, appends the
  node change and the audit row. Extending a still-active subscription
  keeps its start date and extends the end; renewing a revoked/expired
  one starts a new window now. Returns `{ "ok", "subscription_starts_at",
  "subscription_ends_at", "expires_at", "daily_cap_bytes", "change_id" }`.
- `POST /admin/users/{id}/revoke` — revoke subscription, atomically with
  its node change + audit row. Returns `{ "ok", "change_id" }`.
- `POST /admin/users/{id}/activate` — undo revoke (same atomic shape).
- `PUT /admin/users/{id}/cap` — body `{ "daily_cap_bytes": >= 0 }`
  (same atomic shape; nodes see `cap_changed`).

### Devices (mutations: support or admin)
- `GET /admin/users/{id}/devices` — a user's devices (never tokens),
  including `revoked_at` / `token_rotated_at`.
- `POST /admin/devices/{id}/revoke` — revoke any device; the old token
  dies immediately and nodes get a `device_revoked` change.
  Returns `{ "ok", "change_id" }`.
- `POST /admin/devices/{id}/rotate-token` — rotate any device's token;
  the new token is returned exactly once, the old one dies immediately.
  `403 device_revoked` for an already-revoked device.

### Nodes (create/rotate-key: admin role only)
- `GET /admin/nodes` — nodes with region, last heartbeat, last usage
  report, ack cursor, pending changes, applied/expected config version,
  drift flag and `health_score`/`health_status` (never keys). The score
  is 0-100 from heartbeat freshness (50), ack lag (25), config drift
  (15) and report recency (10); `null`/`"unknown"` for a node that has
  never been seen, `healthy` >= 80, `degraded` >= 50, else `unhealthy`.
- `GET /admin/nodes/{id}/health` — the same node row for one node.
- `POST /admin/nodes/{id}/rotate-key` — new node key shown once; old key
  dies immediately.
- `GET /admin/usage/reconciliation` — daily aggregation vs raw applied
  counter reports; `{ ok, checked_rows, mismatches }`.
- `POST /admin/nodes` — body `{ "name", "region"? }`.
  Returns `201 { "id", "node_key" }`; the key is shown exactly once.

### Usage
- `GET /admin/usage?user_id=&days=7` — daily upload/download aggregates
  per user from the daily aggregation table (days clamped to 1..366).

### Audit log (admin role only — entries carry actor IPs)
- `GET /admin/audit-log?limit=100&cursor=<id>` — newest first; `cursor`
  pages to older entries. Each entry: `{ "id", "actor_type"
  ("admin"|"device"), "actor_id" (admin username or device id), "action",
  "target_type", "target_id", "details", "ip", "user_agent",
  "created_at" }`. Includes `admin_login` and `admin_login_failed`.
  Details never contain tokens, keys, passwords or config share links.
