-- Home Threat Hunter - schema version 5
-- Phase 5: watched email addresses and their known breaches.
-- Deliberately no table for passwords: they are checked in memory and discarded.

CREATE TABLE IF NOT EXISTS emails (
    address      TEXT PRIMARY KEY,
    added_at     TEXT NOT NULL,
    last_checked TEXT,
    breach_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS breaches (
    email        TEXT NOT NULL,
    name         TEXT NOT NULL,
    domain       TEXT,
    breach_date  TEXT,
    data_classes TEXT NOT NULL DEFAULT '[]',
    pwn_count    INTEGER,
    checked_at   TEXT NOT NULL,
    PRIMARY KEY (email, name)
);
