-- Home Threat Hunter - schema version 11
-- Backfill remediation keys for findings created before guidance existed.
-- For these modules the entity reference *is* the check/rule key.

UPDATE findings
   SET guidance_key = entity_ref
 WHERE guidance_key IS NULL
   AND entity_ref IS NOT NULL
   AND module IN ('security_baseline', 'defender', 'eventlog');
