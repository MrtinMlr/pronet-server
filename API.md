# ProNet Server API v1

Base path: `/api/v1`. JSON bodies unless noted. Timestamps are unix seconds
(UTC). Errors: `{ "error": { "code": string, "message": string } }`.

Auth types:

- **Device**: `Authorization: Bearer <device_token>` (from registration).
- **Admin**: `Authorization: Bearer <admin_token>` (from admin login).
- **Node**: `X-Node-Key: <node_key>` header.

## Public / device

### `GET /health`
No auth. `{ "status": "ok", "service": "pronet-server", "version": "1.0.0" }`

### `POST /devices/register`
Rate limited. Body: `{ "name"?: string, "platform"?: string }`.
Without auth: creates a new anonymous user + device.
With a valid device token: links the new device to the same user
(`403 device_limit` when the per-user limit is reached).
Returns `201 { "user_id", "device_id", "device_token" }`.
The token is shown once; only its hash is stored.

### `GET /me`
Device auth. User, device and subscription state:
`{ "user_id", "device_id", "subscription": { "state": "active|expired|revoked",
"expires_at", "daily_cap_bytes", "used_today_bytes" } }`.
`used_today_bytes` is computed from node-reported usage (UTC day).

### `GET /subscription`
Device auth, rate limited. The config feed the app imports.
Default response: `text/plain`, standard base64 subscription (share links,
one per line), with a `Subscription-Userinfo` header.
`?format=json` returns `{ "configs": [...], "used_today_bytes",
"daily_cap_bytes", "expires_at" }`.
Refusals: `403 subscription_revoked`, `403 subscription_expired`,
`403 daily_cap_exceeded`.

## Nodes

### `POST /nodes/{id}/usage`
Node auth. Idempotent usage report from node counters:
```json
{
  "report_id": "unique-per-report string",
  "user_id": "usr_...",
  "device_id": "dev_... (optional)",
  "upload_bytes": 123,
  "download_bytes": 456,
  "period_end": 1797860000
}
```
Returns `{ "accepted": true, "duplicate": false }`. Re-sending the same
`report_id` returns `"duplicate": true` and does not double-count.
`period_end` may be in the past (offline backfill). Unknown `user_id`
is rejected with `404 user_not_found`.

### `POST /nodes/{id}/heartbeat`
Node auth. Updates node `last_seen_at`.
Returns `{ "ok": true, "server_time": ... }`.

## Admin (panel-ready)

### `POST /admin/login`
Rate limited. Body `{ "username", "password" }`.
Returns `{ "admin_token", "expires_at" }` (12 h session).
`401 invalid_credentials` otherwise.

### Configs
- `GET /admin/configs` — list all configs (including share links).
- `POST /admin/configs` — create. Body:
  `{ "name", "protocol": "vless|vmess|trojan|ss|wireguard|hysteria2",
     "share_link", "country"?, "city"?, "enabled"?, "sort_order"? }`.
  The share link scheme must match the protocol (`400 invalid_config`).
- `PUT /admin/configs/{id}` — replace a config (same body).
- `DELETE /admin/configs/{id}` — delete a config.

### Users / subscriptions
- `GET /admin/users` — users with state, cap, today's usage, device count.
- `POST /admin/users/{id}/renew` — body `{ "days": 1..3650 }`; extends expiry
  from max(now, current expiry) and reactivates.
- `POST /admin/users/{id}/revoke` — revoke subscription.
- `POST /admin/users/{id}/activate` — undo revoke.
- `PUT /admin/users/{id}/cap` — body `{ "daily_cap_bytes": >= 0 }`.

### Nodes
- `GET /admin/nodes` — nodes with region and last heartbeat (never keys).
- `POST /admin/nodes` — body `{ "name", "region"? }`.
  Returns `201 { "id", "node_key" }`; the key is shown exactly once.

### Usage
- `GET /admin/usage?user_id=&days=7` — daily upload/download aggregates
  per user (days clamped to 1..366).
