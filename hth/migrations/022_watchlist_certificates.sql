-- Home Threat Hunter - schema version 22
-- Local IOC watchlist and certificate-store snapshots.

CREATE TABLE IF NOT EXISTS watchlist (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL CHECK (kind IN ('hash', 'domain', 'ip', 'path')),
    value        TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    last_matched TEXT,
    match_count  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (kind, value)
);
CREATE INDEX IF NOT EXISTS idx_watchlist_kind ON watchlist (kind, value);

-- One row per certificate seen in a trust store. Rows are kept after removal so
-- the page can show history; `present` marks the current state.
CREATE TABLE IF NOT EXISTS certificates (
    store       TEXT NOT NULL,
    thumbprint  TEXT NOT NULL,
    subject     TEXT NOT NULL DEFAULT '',
    issuer      TEXT NOT NULL DEFAULT '',
    not_after   TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    present     INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (store, thumbprint)
);
CREATE INDEX IF NOT EXISTS idx_certificates_store ON certificates (store, present);
