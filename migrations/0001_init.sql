-- ProNet server schema v1.
-- Timestamps are unix seconds (UTC). IDs are opaque text.
-- Schema discipline is Postgres-ready: no SQLite-only types beyond TEXT/INTEGER.

CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    status          TEXT NOT NULL DEFAULT 'active',   -- active | revoked
    daily_cap_bytes INTEGER NOT NULL DEFAULT 1073741824, -- 1 GiB
    expires_at      INTEGER,                          -- NULL = no expiry
    created_at      INTEGER NOT NULL
);

CREATE TABLE devices (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id),
    name        TEXT,
    platform    TEXT,
    token_hash  TEXT NOT NULL UNIQUE,                 -- SHA-256 hex of device token
    created_at  INTEGER NOT NULL,
    last_seen_at INTEGER
);
CREATE INDEX idx_devices_user ON devices(user_id);

CREATE TABLE configs (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    protocol   TEXT NOT NULL,                          -- vless | vmess | trojan | ss | wireguard | hysteria2
    share_link TEXT NOT NULL,                          -- secret: only served to authenticated devices
    country    TEXT,
    city       TEXT,
    enabled    INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE nodes (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    region        TEXT,
    key_hash      TEXT NOT NULL UNIQUE,                -- SHA-256 hex of node key
    last_seen_at  INTEGER,
    created_at    INTEGER NOT NULL
);

-- One row per usage report from a VPN node. report_id is the idempotency key:
-- a node retrying the same report never double-counts.
CREATE TABLE usage_reports (
    report_id      TEXT PRIMARY KEY,
    node_id        TEXT NOT NULL REFERENCES nodes(id),
    user_id        TEXT NOT NULL REFERENCES users(id),
    device_id      TEXT REFERENCES devices(id),
    upload_bytes   INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    period_end     INTEGER NOT NULL,                   -- when the traffic happened (node clock)
    received_at    INTEGER NOT NULL
);
CREATE INDEX idx_usage_user_period ON usage_reports(user_id, period_end);
CREATE INDEX idx_usage_node ON usage_reports(node_id);

CREATE TABLE admins (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,                       -- Argon2id PHC string
    created_at    INTEGER NOT NULL
);

CREATE TABLE admin_sessions (
    token_hash TEXT PRIMARY KEY,                       -- SHA-256 hex of session token
    admin_id   TEXT NOT NULL REFERENCES admins(id),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
