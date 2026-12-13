-- Home Threat Hunter - schema version 18
-- One row per CIS assessment, so the score can be charted over time.

CREATE TABLE IF NOT EXISTS cis_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    checked_at     TEXT NOT NULL,
    score          INTEGER NOT NULL,
    grade          TEXT NOT NULL,
    passed         INTEGER NOT NULL,
    failed         INTEGER NOT NULL,
    unknown        INTEGER NOT NULL,
    not_applicable INTEGER NOT NULL,
    total          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cis_history_checked ON cis_history (checked_at);

-- Seed one point from the current results, if any, so the first chart is not
-- empty just because the upgrade happened after the last assessment.
INSERT INTO cis_history (checked_at, score, grade, passed, failed, unknown, not_applicable, total)
SELECT checked_at, score,
       CASE WHEN score >= 90 THEN 'A' WHEN score >= 80 THEN 'B'
            WHEN score >= 70 THEN 'C' WHEN score >= 60 THEN 'D' ELSE 'F' END,
       passed, failed, unknown, not_applicable, total
FROM (
    SELECT MAX(checked_at) AS checked_at,
           COALESCE(CAST(ROUND(100.0 * SUM(CASE WHEN status = 'pass' THEN 1 ELSE 0 END) /
               NULLIF(SUM(CASE WHEN status IN ('pass', 'fail') THEN 1 ELSE 0 END), 0)) AS INTEGER),
               0) AS score,
           SUM(CASE WHEN status = 'pass' THEN 1 ELSE 0 END) AS passed,
           SUM(CASE WHEN status = 'fail' THEN 1 ELSE 0 END) AS failed,
           SUM(CASE WHEN status = 'unknown' THEN 1 ELSE 0 END) AS unknown,
           SUM(CASE WHEN status = 'not_applicable' THEN 1 ELSE 0 END) AS not_applicable,
           COUNT(*) AS total
    FROM cis_results
) WHERE total > 0;
