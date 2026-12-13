-- Home Threat Hunter - schema version 13
-- Feed/rule generation, so new indicators are actually applied to old files.
--
-- Incremental scans skip files whose path, size and mtime are unchanged. That is
-- what makes a nightly scan cheap, but it also means a freshly downloaded feed
-- would never be checked against files that were scanned yesterday. Bumping this
-- generation invalidates the cache once, forcing a full re-inspection.

ALTER TABLE scan_cache ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;

INSERT INTO app_meta (key, value) VALUES ('scan_generation', '1')
    ON CONFLICT(key) DO UPDATE SET value = '1';
