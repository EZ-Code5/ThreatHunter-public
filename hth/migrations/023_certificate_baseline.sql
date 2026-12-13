-- Home Threat Hunter - schema version 23
-- Mark certificates that belonged to a store's first baseline. They are real
-- trust-store contents, but they are not "new certificate" events.

ALTER TABLE certificates ADD COLUMN baseline INTEGER NOT NULL DEFAULT 0;
UPDATE certificates SET baseline = 1;
