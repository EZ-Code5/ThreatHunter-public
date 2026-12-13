-- Home Threat Hunter - schema version 17
-- Cached direct-lookup answers (AlienVault OTX), one row per entity.
--
-- The map and the observed-domains page only look up an address or domain when
-- the user presses the button, and never more often than the TTL allows.

CREATE TABLE IF NOT EXISTS intel_lookups (
    kind       TEXT NOT NULL,              -- ip | domain
    value      TEXT NOT NULL,
    source     TEXT NOT NULL,              -- otx
    status     TEXT NOT NULL,              -- found | clean | error | rate_limited | not_configured
    score      INTEGER NOT NULL DEFAULT 0, -- pulse count
    summary    TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '{}', -- pulse names, tags, reputation
    checked_at TEXT NOT NULL,
    PRIMARY KEY (kind, value, source)
);
CREATE INDEX IF NOT EXISTS idx_intel_lookups_checked ON intel_lookups (checked_at);
