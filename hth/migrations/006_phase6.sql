-- Home Threat Hunter - schema version 6
-- Phase 6: scheduling and reporting metadata.

CREATE TABLE IF NOT EXISTS reports (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    path       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Scheduled tasks the app created, so Settings can show and remove them.
CREATE TABLE IF NOT EXISTS scheduled_tasks (
    name       TEXT PRIMARY KEY,   -- full task path, e.g. \HomeThreatHunter\Nightly audit
    kind       TEXT NOT NULL,
    schedule   TEXT NOT NULL,
    command    TEXT NOT NULL,
    created_at TEXT NOT NULL,
    removed_at TEXT
);
