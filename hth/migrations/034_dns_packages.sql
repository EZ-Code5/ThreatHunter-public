-- Keep Authenticode and package integrity distinct.
ALTER TABLE dns_signatures ADD COLUMN package_name TEXT;
ALTER TABLE dns_signatures ADD COLUMN package_status TEXT;
ALTER TABLE dns_signatures ADD COLUMN package_publisher TEXT;
