-- Home Threat Hunter - schema version 21
-- Per-step progress for composite jobs (Refresh & scan).
--
-- A step row is created when the job starts and updated in place, so the
-- dashboard can show every stage - including what a stage is doing right now -
-- without parsing a free-text message.

CREATE TABLE IF NOT EXISTS job_steps (
    job_id      INTEGER NOT NULL,
    step        INTEGER NOT NULL,
    key         TEXT NOT NULL,
    label       TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'pending', -- pending|running|done|skipped|failed
    message     TEXT NOT NULL DEFAULT '',
    started_at  TEXT,
    finished_at TEXT,
    PRIMARY KEY (job_id, step)
);
CREATE INDEX IF NOT EXISTS idx_job_steps_job ON job_steps (job_id, step);
