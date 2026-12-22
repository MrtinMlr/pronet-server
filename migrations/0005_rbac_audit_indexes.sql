-- RBAC roles, audit-log forensics (IP / User-Agent), and indexes for the
-- query shapes the admin panel and auth paths actually run.
-- Timestamps are unix seconds (UTC).

-- admin = everything incl. config share links, node keys, audit log.
-- support = user/device operations + operational reads, no secrets.
-- viewer = read-only operational data, no secrets.
-- Existing accounts become full admins (the only kind that existed).
ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'
    CHECK (role IN ('admin', 'support', 'viewer'));

-- Who called, not just who acted: peer IP (or first X-Forwarded-For entry
-- when TRUST_PROXY_HEADERS is on) and User-Agent, truncated server-side.
ALTER TABLE admin_audit_log ADD COLUMN ip TEXT;
ALTER TABLE admin_audit_log ADD COLUMN user_agent TEXT;

-- Auth lookups: token_hash / key_hash / username are UNIQUE already, so
-- they are indexed; these cover the joins and filters around them.
CREATE INDEX idx_admin_sessions_admin ON admin_sessions(admin_id);
CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_at);

-- Panel lists and stats: users by state/expiry, devices by liveness,
-- nodes by heartbeat, configs in serving order.
CREATE INDEX idx_users_status_ends ON users(status, subscription_ends_at);
CREATE INDEX idx_devices_liveness ON devices(revoked_at, last_seen_at);
CREATE INDEX idx_nodes_last_seen ON nodes(last_seen_at);
CREATE INDEX idx_configs_serving ON configs(enabled, sort_order, created_at);

-- Usage ranges by day across all users (stats, admin usage). The
-- (user_id, day_start) primary key only covers per-user lookups.
CREATE INDEX idx_daily_usage_day ON daily_usage(day_start);
CREATE INDEX idx_counter_state_user ON counter_state(user_id);

-- Audit filtering by actor/action over time (the (created_at, id) index
-- from 0002 covers plain newest-first paging).
CREATE INDEX idx_audit_actor ON admin_audit_log(actor_id, created_at);
CREATE INDEX idx_audit_action ON admin_audit_log(action, created_at);
