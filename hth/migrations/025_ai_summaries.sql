-- Home Threat Hunter - schema version 25
-- Cached local-AI explanations. Keyed by the prompt payload, model and prompt
-- version; never contains secrets or the raw database.

CREATE TABLE IF NOT EXISTS ai_summaries (
    key        TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,        -- finding|group
    subject_id TEXT NOT NULL,
    model      TEXT NOT NULL DEFAULT '',
    summary    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_summaries_subject ON ai_summaries (kind, subject_id);
