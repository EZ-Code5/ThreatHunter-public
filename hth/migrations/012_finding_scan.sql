-- Home Threat Hunter - schema version 12
-- Attach a finding to the scan run that produced it, so a run's detail page is
-- exact instead of being derived from timestamps.

ALTER TABLE findings ADD COLUMN scan_id INTEGER;
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id);
