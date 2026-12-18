-- Latest check of the current file at a requester path, independent of event time.
CREATE TABLE dns_signatures (
    image TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    signer TEXT,
    checked_at TEXT NOT NULL
);
CREATE INDEX dns_requests_image ON dns_requests(image);
