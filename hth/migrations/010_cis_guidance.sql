-- Home Threat Hunter - schema version 10
-- Usability: remediation keys, rich scan-run detail, CIS benchmark results.

-- Stable key into hth.core.guidance, so a finding can explain itself and how to fix it.
ALTER TABLE findings ADD COLUMN guidance_key TEXT;

-- What a scan actually reported, kept with the run so the UI can show details
-- long after the job row has been pruned.
ALTER TABLE scan_runs ADD COLUMN notes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scan_runs ADD COLUMN unavailable TEXT NOT NULL DEFAULT '[]';

-- One row per CIS-aligned control, refreshed on every assessment.
CREATE TABLE IF NOT EXISTS cis_results (
    control_id  TEXT PRIMARY KEY,
    section     TEXT NOT NULL,
    title       TEXT NOT NULL,
    cis_ref     TEXT NOT NULL DEFAULT '',
    level       TEXT NOT NULL DEFAULT 'L1',
    severity    TEXT NOT NULL DEFAULT 'medium',
    status      TEXT NOT NULL,           -- pass|fail|unknown|not_applicable
    observed    TEXT NOT NULL DEFAULT '',
    expected    TEXT NOT NULL DEFAULT '',
    checked_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cis_status ON cis_results (status, section);
