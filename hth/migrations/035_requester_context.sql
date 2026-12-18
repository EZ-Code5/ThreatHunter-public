-- The signature at a new location is never the verdict for the original path.
ALTER TABLE dns_signatures ADD COLUMN current_path TEXT;
ALTER TABLE dns_signatures ADD COLUMN current_status TEXT;
ALTER TABLE dns_signatures ADD COLUMN current_signer TEXT;
ALTER TABLE dns_signatures ADD COLUMN current_version TEXT;
UPDATE OR IGNORE dns_requests SET image = '<unknown process>'
 WHERE lower(image) IN ('<unknown process>', 'unknown process');
DELETE FROM dns_signatures WHERE lower(image) IN ('<unknown process>', 'unknown process');
