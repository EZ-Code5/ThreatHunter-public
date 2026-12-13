-- Home Threat Hunter - schema version 24
-- Snapshot of file-association commands so legitimate changes can be baselined.

CREATE TABLE IF NOT EXISTS file_associations (
    label      TEXT PRIMARY KEY,
    key_path   TEXT NOT NULL,
    command    TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    present    INTEGER NOT NULL DEFAULT 1
);
