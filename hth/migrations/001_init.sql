-- Home Threat Hunter - schema version 1
-- Phase 0/1 core. Later phases add new numbered files.

CREATE TABLE IF NOT EXISTS app_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL          -- JSON-encoded, never secrets
);

-- Threat-intel providers. Present from the start so the dashboard can render
-- a status chip even before a provider exists ("not_configured").
CREATE TABLE IF NOT EXISTS sources (
    name        TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'not_configured',
    last_ok     TEXT,
    last_error  TEXT,
    item_count  INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT
);

-- Long-running work is executed in a separate process; the UI polls this table.
CREATE TABLE IF NOT EXISTS jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    params      TEXT NOT NULL DEFAULT '{}',
    state       TEXT NOT NULL DEFAULT 'queued',   -- queued|running|done|failed|cancelled
    progress    INTEGER NOT NULL DEFAULT 0,
    total       INTEGER NOT NULL DEFAULT 0,
    message     TEXT,
    error       TEXT,
    pid         INTEGER,
    elevated    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    started_at  TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_state ON jobs (state, created_at);

CREATE TABLE IF NOT EXISTS scan_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    state        TEXT NOT NULL DEFAULT 'running',
    files_seen   INTEGER NOT NULL DEFAULT 0,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    bytes_read   INTEGER NOT NULL DEFAULT 0,
    error        TEXT
);

-- Hash and signature cache, keyed by path and updated when mtime/size change.
CREATE TABLE IF NOT EXISTS files (
    path        TEXT PRIMARY KEY,
    size        INTEGER NOT NULL DEFAULT 0,
    mtime       REAL NOT NULL DEFAULT 0,
    sha256      TEXT,
    md5         TEXT,
    sha1        TEXT,
    filetype    TEXT,
    signer      TEXT,
    sig_status  TEXT,            -- valid|invalid|unsigned|untrusted|unknown
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files (sha256);

-- "The dedupe_key is what stops the dashboard re-reporting the same problem
--  on every scan." One row per distinct problem, with counters.
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key  TEXT NOT NULL UNIQUE,
    module      TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low', 'info')),
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '{}',
    entity_ref  TEXT,
    status      TEXT NOT NULL DEFAULT 'new'
                CHECK (status IN ('new', 'acknowledged', 'false_positive', 'resolved')),
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings (severity, status, last_seen);

-- Audit log + undo payload for every action the app takes.
CREATE TABLE IF NOT EXISTS actions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '{}',
    undo        TEXT NOT NULL DEFAULT '{}',
    elevated    INTEGER NOT NULL DEFAULT 0,
    undone_at   TEXT
);

CREATE TABLE IF NOT EXISTS allowlist (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,        -- path|hash|rule|indicator
    value       TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    UNIQUE (kind, value)
);

-- Security posture checks with drift detection (Defender, boot, firewall, ...).
-- Column is ``check_name`` because CHECK is a SQL keyword.
CREATE TABLE IF NOT EXISTS security_state (
    check_name  TEXT PRIMARY KEY,
    area        TEXT NOT NULL,
    status      TEXT NOT NULL,        -- ok|warn|fail|info|unavailable
    detail      TEXT NOT NULL DEFAULT '{}',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);

-- One row per auto-start artefact, stable across scans.
CREATE TABLE IF NOT EXISTS persistence_entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_key    TEXT NOT NULL UNIQUE,   -- location + identity hash
    location     TEXT NOT NULL,
    key_path     TEXT,
    name         TEXT NOT NULL,
    command      TEXT NOT NULL DEFAULT '',
    resolved_path TEXT,
    sha256       TEXT,
    signer       TEXT,
    sig_status   TEXT,
    enabled      INTEGER NOT NULL DEFAULT 1,
    raw          TEXT NOT NULL DEFAULT '{}',
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    scan_id      INTEGER,
    disabled_action_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_persist_location ON persistence_entries (location);
CREATE INDEX IF NOT EXISTS idx_persist_name ON persistence_entries (name);
