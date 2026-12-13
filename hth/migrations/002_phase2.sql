-- Home Threat Hunter - schema version 2
-- Phase 2: change watcher baseline, file checker, external lookup cache.

-- One row per watched file, keyed by the watch root and its relative path so a
-- root can be re-pointed without losing history.
CREATE TABLE IF NOT EXISTS baseline (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    root        TEXT NOT NULL,
    rel_path    TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'file',   -- file|dir|manifest
    size        INTEGER NOT NULL DEFAULT 0,
    mtime       REAL NOT NULL DEFAULT 0,
    sha256      TEXT,
    state       TEXT NOT NULL DEFAULT 'present', -- present|accepted|missing
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    accepted_at TEXT,
    UNIQUE (root, rel_path)
);
CREATE INDEX IF NOT EXISTS idx_baseline_root ON baseline (root);

-- Result of one file-checker run. Kept so the UI can render the last N checks
-- and so a right-click "Check with ThreatHunter" has somewhere to land.
CREATE TABLE IF NOT EXISTS file_checks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id        INTEGER,
    path          TEXT NOT NULL,
    size          INTEGER NOT NULL DEFAULT 0,
    filetype      TEXT NOT NULL DEFAULT 'unknown',
    sha256        TEXT,
    sha1          TEXT,
    md5           TEXT,
    sig_status    TEXT,
    signer        TEXT,
    vt_positives  INTEGER,
    vt_total      INTEGER,
    vt_names      TEXT,
    mb_family     TEXT,
    mb_tags       TEXT,
    mb_first_seen TEXT,
    verdict       TEXT NOT NULL DEFAULT 'unknown',
    detail        TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_checks_created ON file_checks (created_at);

-- External lookup cache: one row per (hash, provider). Keyed by hash so the
-- same file checked twice (or from two paths) costs one API call.
CREATE TABLE IF NOT EXISTS file_verdicts (
    sha256     TEXT NOT NULL,
    source     TEXT NOT NULL,
    status     TEXT NOT NULL,
    found      INTEGER NOT NULL DEFAULT 0,
    payload    TEXT NOT NULL DEFAULT '{}',
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (sha256, source)
);
