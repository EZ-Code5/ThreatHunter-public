-- Home Threat Hunter - schema version 9
-- Reliability pass: incremental scan cache.
--
-- A file whose path, size and mtime match the last scan is not read or
-- YARA-scanned again. Content changes that preserve all three are not detected;
-- that trade-off is documented and is what makes a nightly scan cheap.

CREATE TABLE IF NOT EXISTS scan_cache (
    path       TEXT PRIMARY KEY,
    size       INTEGER NOT NULL,
    mtime      REAL NOT NULL,
    sha256     TEXT,
    yara_hits  INTEGER NOT NULL DEFAULT 0,
    scanned_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_cache_scanned ON scan_cache (scanned_at);
