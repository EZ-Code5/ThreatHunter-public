-- Older resolved rows cannot always distinguish an operator from a collector.
-- Leave their original state in place without exporting an inferred decision.
ALTER TABLE findings ADD COLUMN decision_at TEXT;
ALTER TABLE findings ADD COLUMN reopened_at TEXT;
