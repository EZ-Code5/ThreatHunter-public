-- Home Threat Hunter - schema version 4
-- Phase 4: LAN devices, their ports, and the outbound destination baseline.

CREATE TABLE IF NOT EXISTS devices (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    mac           TEXT NOT NULL UNIQUE,
    ip            TEXT,
    vendor        TEXT,
    hostname      TEXT,
    label         TEXT,
    trusted       INTEGER NOT NULL DEFAULT 0,
    ports         TEXT NOT NULL DEFAULT '[]',
    risk          TEXT NOT NULL DEFAULT '[]',
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    vendor_history TEXT NOT NULL DEFAULT '[]',
    seen_count    INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices (ip);

CREATE TABLE IF NOT EXISTS device_ports (
    device_id INTEGER NOT NULL,
    port      INTEGER NOT NULL,
    state     TEXT NOT NULL DEFAULT 'open',
    seen_at   TEXT NOT NULL,
    PRIMARY KEY (device_id, port)
);

-- Every external destination this machine has talked to, so a *new* one stands
-- out even when no feed knows the address.
CREATE TABLE IF NOT EXISTS net_endpoints (
    process_path TEXT NOT NULL,
    remote_ip    TEXT NOT NULL,
    remote_port  INTEGER NOT NULL,
    proto        TEXT NOT NULL DEFAULT 'tcp',
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    PRIMARY KEY (process_path, remote_ip, remote_port, proto)
);
CREATE INDEX IF NOT EXISTS idx_endpoints_first ON net_endpoints (first_seen);
