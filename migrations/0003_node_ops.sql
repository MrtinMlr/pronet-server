-- Node operations visibility (fifth audit): change-feed acknowledgement,
-- last usage report, applied config version, node key rotation bookkeeping.
ALTER TABLE nodes ADD COLUMN last_report_at INTEGER;
ALTER TABLE nodes ADD COLUMN last_ack_cursor INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN last_ack_at INTEGER;
ALTER TABLE nodes ADD COLUMN applied_config_version INTEGER;
ALTER TABLE nodes ADD COLUMN key_rotated_at INTEGER;
