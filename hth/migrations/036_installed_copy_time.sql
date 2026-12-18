-- Record when a separately installed copy was checked, and drop legacy
-- unknown-process duplicates that migration 035 could not rename.
ALTER TABLE dns_signatures ADD COLUMN current_checked_at TEXT;
DELETE FROM dns_requests
 WHERE lower(image) IN ('<unknown process>', 'unknown process')
   AND image != '<unknown process>';
