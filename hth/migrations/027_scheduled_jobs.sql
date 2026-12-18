-- Historical jobs do not identify who launched them.
ALTER TABLE jobs ADD COLUMN scheduled INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_scheduled_jobs ON jobs(kind, id) WHERE scheduled = 1;
