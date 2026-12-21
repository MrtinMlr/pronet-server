-- ProNet server schema v2 (fourth-audit technical points).
-- Counter-based usage accounting, device revocation, subscription dates,
-- revocation propagation (changes feed) and the admin audit log.
-- Timestamps are unix seconds (UTC).

-- Explicit subscription window. expires_at (v1) is kept as a mirror of
-- subscription_ends_at for backward compatibility.
ALTER TABLE users ADD COLUMN subscription_starts_at INTEGER;
ALTER TABLE users ADD COLUMN subscription_ends_at INTEGER;
UPDATE users SET subscription_starts_at = created_at,
                 subscription_ends_at = expires_at;

-- Device revocation / token rotation bookkeeping. A revoked device's
-- token_hash is also replaced, so the old token can never authenticate.
ALTER TABLE devices ADD COLUMN revoked_at INTEGER;
ALTER TABLE devices ADD COLUMN token_rotated_at INTEGER;

-- Raw counter reports exactly as received from nodes, kept separate from
-- the daily aggregation below. report_id is the idempotency key.
-- applied = 1 when the report moved the counters; otherwise reason says
-- why not (out_of_order | stale_epoch). Duplicate report_ids are not
-- stored twice (primary key) and are acknowledged as duplicates.
CREATE TABLE raw_counter_reports (
    report_id               TEXT PRIMARY KEY,
    node_id                 TEXT NOT NULL REFERENCES nodes(id),
    user_id                 TEXT NOT NULL REFERENCES users(id),
    device_id               TEXT REFERENCES devices(id),
    counter_epoch           INTEGER NOT NULL,
    counter_sequence        INTEGER NOT NULL,
    cumulative_uplink_bytes   INTEGER NOT NULL,
    cumulative_downlink_bytes INTEGER NOT NULL,
    delta_uplink_bytes      INTEGER NOT NULL DEFAULT 0,
    delta_downlink_bytes    INTEGER NOT NULL DEFAULT 0,
    applied                 INTEGER NOT NULL DEFAULT 0,
    reason                  TEXT NOT NULL DEFAULT 'applied',
    period_end              INTEGER NOT NULL,
    received_at             INTEGER NOT NULL
);
CREATE INDEX idx_raw_reports_user ON raw_counter_reports(user_id, received_at);
CREATE INDEX idx_raw_reports_node ON raw_counter_reports(node_id, received_at);

-- Last accepted counter state per (node, user). The backend diffs each new
-- cumulative report against this row inside the same transaction.
CREATE TABLE counter_state (
    node_id                 TEXT NOT NULL REFERENCES nodes(id),
    user_id                 TEXT NOT NULL REFERENCES users(id),
    device_id               TEXT REFERENCES devices(id),
    counter_epoch           INTEGER NOT NULL,
    counter_sequence        INTEGER NOT NULL,
    cumulative_uplink_bytes   INTEGER NOT NULL,
    cumulative_downlink_bytes INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    PRIMARY KEY (node_id, user_id)
);

-- Daily aggregation, separate from raw reports. One row per user per UTC
-- day; updated in the same transaction that accepts a counter delta.
CREATE TABLE daily_usage (
    user_id        TEXT NOT NULL REFERENCES users(id),
    day_start      INTEGER NOT NULL, -- unix seconds at UTC midnight
    upload_bytes   INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (user_id, day_start)
);

-- Backfill daily aggregation from any v1 delta-ledger rows.
INSERT INTO daily_usage (user_id, day_start, upload_bytes, download_bytes, updated_at)
SELECT user_id,
       CAST(period_end / 86400 AS INTEGER) * 86400,
       SUM(upload_bytes), SUM(download_bytes), MAX(received_at)
FROM usage_reports
GROUP BY user_id, CAST(period_end / 86400 AS INTEGER) * 86400;

-- Revocation / subscription change feed for nodes. id is a monotonic
-- cursor: nodes poll with ?cursor=<last id seen> and apply changes in
-- order; an offline node catches up from its last cursor on reconnect.
-- Payloads never contain tokens, keys or config share links.
CREATE TABLE changes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL, -- subscription_revoked | subscription_renewed |
                              -- subscription_activated | cap_changed |
                              -- device_revoked | device_token_rotated
    user_id    TEXT,
    device_id  TEXT,
    payload    TEXT NOT NULL, -- JSON, secret-free
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_changes_user ON changes(user_id, id);

-- Admin audit log: who did what to which target, and when.
-- details is secret-free JSON (never tokens, keys, passwords or links).
CREATE TABLE admin_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_type  TEXT NOT NULL, -- admin | device
    actor_id    TEXT NOT NULL, -- admin username or device id
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL, -- user | device | config | node | admin
    target_id   TEXT,
    details     TEXT NOT NULL DEFAULT '{}',
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_audit_created ON admin_audit_log(created_at, id);
