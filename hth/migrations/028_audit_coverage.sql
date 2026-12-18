-- The audit inside a refresh has its own outcome and finish time.
CREATE VIEW audit_history AS
    SELECT id AS job_id, kind, elevated, started_at, finished_at, state,
           COALESCE(error, message) AS message
      FROM jobs WHERE kind = 'audit'
    UNION ALL
    SELECT j.id, j.kind, j.elevated, s.started_at, s.finished_at, s.state, s.message
      FROM jobs j JOIN job_steps s ON s.job_id = j.id
     WHERE j.kind = 'refresh' AND s.key = 'audit' AND s.started_at IS NOT NULL;

CREATE TABLE audit_components (
    job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    items INTEGER NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY(job_id, kind)
);
