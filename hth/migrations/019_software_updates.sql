-- Home Threat Hunter - schema version 19
-- History of user-requested winget upgrades.
--
-- Unlike the rest of the app these actions are not reversible: an upgrade
-- replaces the installed version. The table exists so the UI can say exactly
-- what ran, when, and what winget answered.

CREATE TABLE IF NOT EXISTS software_updates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id  TEXT NOT NULL,
    name        TEXT,
    state       TEXT NOT NULL DEFAULT 'running', -- running|done|failed|skipped
    output      TEXT NOT NULL DEFAULT '',
    started_at  TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_software_updates_started ON software_updates (started_at);
