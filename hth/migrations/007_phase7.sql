-- Home Threat Hunter - schema version 7
-- Phase 7: event-log hunting and execution forensics.

CREATE TABLE IF NOT EXISTS execution_artifacts (
    path        TEXT PRIMARY KEY,
    source      TEXT NOT NULL,          -- amcache
    sha1        TEXT,
    signer      TEXT,
    first_run   TEXT,
    last_run    TEXT,
    exists_now  INTEGER NOT NULL DEFAULT 0,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_execution_last ON execution_artifacts (last_seen);

CREATE TABLE IF NOT EXISTS usb_devices (
    instance_id TEXT PRIMARY KEY,
    vendor      TEXT,
    product     TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);
