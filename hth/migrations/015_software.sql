-- Home Threat Hunter - schema version 15
-- Installed applications with a newer version available from winget.
--
-- This is an inventory, not a vulnerability feed: "out of date" is a fact,
-- "vulnerable" would be a guess. Rows disappear when the package is updated.

CREATE TABLE IF NOT EXISTS software (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    package_id TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    installed  TEXT,
    available  TEXT,
    source     TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_software_name ON software (name);
