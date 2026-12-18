-- NULL means the run predates snapshots or has not finished collecting.
ALTER TABLE scan_runs ADD COLUMN expected_findings INTEGER;
CREATE TABLE scan_observations (
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    dedupe_key TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX idx_scan_observations ON scan_observations(scan_id);

-- Only retained explicit links can be recovered. Mark these runs incomplete.
INSERT INTO scan_observations(scan_id,dedupe_key,severity,title,description,evidence,last_seen)
    SELECT f.scan_id,f.dedupe_key,f.severity,f.title,f.description,f.evidence,f.last_seen
      FROM findings f JOIN scan_runs r ON r.id=f.scan_id;

CREATE TABLE scan_file_hits (
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT,
    yara_hits INTEGER NOT NULL,
    scanned_at TEXT NOT NULL,
    PRIMARY KEY(scan_id, path)
);
