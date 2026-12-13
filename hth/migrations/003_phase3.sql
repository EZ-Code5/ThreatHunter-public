-- Home Threat Hunter - schema version 3
-- Phase 3: threat-intel indicators, YARA rule bookkeeping, quarantine, DNS history.

CREATE TABLE IF NOT EXISTS indicators (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    type       TEXT NOT NULL,           -- sha256|sha1|md5|ipv4|ipv6|domain|url
    value      TEXT NOT NULL,           -- lower-cased, normalised
    source     TEXT NOT NULL,           -- otx|threatfox|feodo|...
    context    TEXT NOT NULL DEFAULT '',-- pulse name / malware family
    confidence INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT,
    last_seen  TEXT,
    expires_at TEXT,
    UNIQUE (type, value, source, context)
);
CREATE INDEX IF NOT EXISTS idx_indicators_lookup ON indicators (type, value);
CREATE INDEX IF NOT EXISTS idx_indicators_expiry ON indicators (expires_at);

-- One row per rule in the compiled pack, so individual rules can be muted
-- without recompiling and so the UI can show which rules actually fire.
CREATE TABLE IF NOT EXISTS yara_rules (
    name          TEXT PRIMARY KEY,
    namespace     TEXT NOT NULL DEFAULT '',
    tags          TEXT NOT NULL DEFAULT '[]',
    enabled       INTEGER NOT NULL DEFAULT 1,
    matches       INTEGER NOT NULL DEFAULT 0,
    last_matched  TEXT
);

-- Quarantined files are sealed with DPAPI under the current user, so the blob
-- is unreadable to other accounts and cannot be accidentally executed.
CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256        TEXT NOT NULL,
    original_path TEXT NOT NULL,
    blob_path     TEXT NOT NULL,
    size          INTEGER NOT NULL DEFAULT 0,
    note          TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    restored_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_quarantine_created ON quarantine (created_at);

-- Passive DNS history: every name seen in the resolver cache, with first/last
-- sighting. New names between scans are the interesting signal.
CREATE TABLE IF NOT EXISTS dns_history (
    name        TEXT NOT NULL,
    resolved_ip TEXT NOT NULL DEFAULT '',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (name, resolved_ip)
);
CREATE INDEX IF NOT EXISTS idx_dns_history_last ON dns_history (last_seen);

-- Link a scan run to the job that produced it so the UI can follow progress.
ALTER TABLE scan_runs ADD COLUMN job_id INTEGER;
