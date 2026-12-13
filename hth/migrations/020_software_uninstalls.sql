-- Home Threat Hunter - schema version 20
-- History of user-requested winget uninstalls.
--
-- Like updates, an uninstall is not reversible from the app. The row keeps the
-- exact package/name, the result and winget's answer so the UI never has to
-- pretend an uninstall succeeded.

CREATE TABLE IF NOT EXISTS software_uninstalls (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id  TEXT NOT NULL DEFAULT '',
    name        TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'running', -- running|done|failed|skipped
    output      TEXT NOT NULL DEFAULT '',
    started_at  TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_software_uninstalls_started
    ON software_uninstalls (started_at);
