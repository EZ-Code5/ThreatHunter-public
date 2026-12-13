-- Home Threat Hunter - schema version 16
-- Offline IP geolocation for the connection map.
--
-- Ranges are stored as fixed-width hex text so IPv4 and IPv6 compare
-- lexicographically in SQLite (which has no 128-bit integer). The database is
-- DB-IP Lite, downloaded on demand; destination IPs never leave the machine.

CREATE TABLE IF NOT EXISTS geoip_ranges (
    version   INTEGER NOT NULL,   -- 4 or 6
    start_hex TEXT NOT NULL,
    end_hex   TEXT NOT NULL,
    country   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_geoip_start ON geoip_ranges (version, start_hex);

CREATE TABLE IF NOT EXISTS map_peers (
    remote_ip   TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    proto       TEXT NOT NULL,
    process     TEXT,
    status      TEXT,
    country     TEXT,
    country_name TEXT,
    lat         REAL,
    lon         REAL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (remote_ip, remote_port, proto)
);
CREATE INDEX IF NOT EXISTS idx_map_peers_last ON map_peers (last_seen);
