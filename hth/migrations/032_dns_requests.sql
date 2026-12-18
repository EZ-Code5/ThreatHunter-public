-- Individual Sysmon DNS observations are independent of cache snapshots.
CREATE TABLE dns_requests (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    image TEXT NOT NULL,
    record_id TEXT NOT NULL,
    UNIQUE(name, requested_at, image, record_id)
);
CREATE INDEX dns_requests_time ON dns_requests(requested_at);
