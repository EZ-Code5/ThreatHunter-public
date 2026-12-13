-- Home Threat Hunter - schema version 26
-- Distinguish state findings that were closed automatically when a complete
-- check came back clean. If the same state problem returns, ingest() reopens
-- only these rows; a user's resolved/false-positive decision is never reopened.

ALTER TABLE findings ADD COLUMN auto_resolved INTEGER NOT NULL DEFAULT 0;
