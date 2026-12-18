-- Old expand() discarded path scope. Reproduce its host extraction and
-- require matching feed metadata. Do not discard ambiguous or independent rows.
WITH urls AS (
    SELECT source, context, first_seen, confidence,
           substr(value, instr(value, '://') + 3) AS tail
    FROM indicators WHERE type = 'url' AND source IN ('otx', 'threatfox')
), authorities AS (
    SELECT *, substr(tail, 1, instr(tail || '/', '/') - 1) AS authority FROM urls
)
UPDATE indicators SET type = 'url_host'
WHERE type = 'domain' AND (
    (source = 'openphish' AND context = 'OpenPhish phishing URL')
    OR (value, source, context, first_seen, confidence) IN (
        SELECT rtrim(substr(authority, 1, instr(authority || ':', ':') - 1), '.'),
               source, context, first_seen, confidence FROM authorities
    )
);

-- Preserve history and manual decisions. An independent direct hit can reopen.
UPDATE findings AS f SET status = 'resolved', auto_resolved = 1
WHERE module = 'threatscan' AND status = 'new' AND decision_at IS NULL
  AND title = 'DNS lookup of a known-bad domain: ' || entity_ref
  AND CASE WHEN json_valid(evidence) THEN
      json_extract(evidence, '$.domain') = entity_ref
      AND json_array_length(evidence, '$.indicators') = 1
      AND json_array_length(evidence, '$.sources') = 1
      AND EXISTS (
          SELECT 1 FROM indicators i WHERE i.type = 'url_host' AND i.value = f.entity_ref
            AND i.source = json_extract(f.evidence, '$.sources[0]')
            AND i.context = json_extract(f.evidence, '$.indicators[0].context')
      )
  END
  AND NOT EXISTS (
      SELECT 1 FROM indicators d WHERE d.type = 'domain'
        AND (d.value = f.entity_ref OR f.entity_ref LIKE '%.' || d.value)
  );
