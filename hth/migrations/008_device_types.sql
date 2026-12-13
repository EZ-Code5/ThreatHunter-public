-- Home Threat Hunter - schema version 8
-- Device identification: what a device *is*, not just who made it.

ALTER TABLE devices ADD COLUMN device_type TEXT;
ALTER TABLE devices ADD COLUMN server_hint TEXT;
ALTER TABLE devices ADD COLUMN name_source TEXT;
