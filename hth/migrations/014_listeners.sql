-- Home Threat Hunter - schema version 14
-- What is listening on this PC, and whether it deserves a second look.

CREATE TABLE IF NOT EXISTS listeners (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    proto      TEXT NOT NULL DEFAULT 'tcp',
    address    TEXT NOT NULL,
    port       INTEGER NOT NULL,
    scope      TEXT NOT NULL DEFAULT 'loopback',   -- loopback|lan
    pid        INTEGER,
    process    TEXT,
    exe        TEXT,
    sha256     TEXT,
    signer     TEXT,
    sig_status TEXT,
    expected   INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    UNIQUE (proto, address, port, exe)
);
CREATE INDEX IF NOT EXISTS idx_listeners_scope ON listeners (scope, port);
