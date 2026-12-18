"""Indicator normalisation, storage and matching."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from hth.intel.indicators import (
    HIGH_CONFIDENCE,
    Indicator,
    IndicatorMatcher,
    counts,
    expand,
    expire,
    is_matchable_ip,
    normalize_value,
    severity_for,
    upsert_many,
)

SHA = "a" * 64


def test_url_scope_and_direct_hit(conn):
    url = "https://SteamCommunity.com/profiles/Case?key=X"
    upsert_many(conn, [Indicator("url", url, "threatfox", "win.vidar", 100)])
    matcher = IndicatorMatcher(conn)
    assert matcher.match_url(url)
    assert not matcher.match_url(url.lower())
    assert not matcher.match_domain("steamcommunity.com")
    assert not matcher.match_domain("api.steamcommunity.com")
    upsert_many(conn, [Indicator("domain", "steamcommunity.com", "threatfox", "win.vidar", 75)])
    matcher = IndicatorMatcher(conn)
    assert matcher.match_domain("steamcommunity.com")[0]["confidence"] == 75
    assert matcher.match_domain("api.steamcommunity.com")
    assert matcher.match_url(url)


def test_legacy_url_scope(conn):
    from hth import db

    for host, status in [("steamcommunity.com", "new"), ("other.example", "acknowledged"),
                         ("mixed.example", "new")]:
        conn.executemany(
            "INSERT INTO indicators(type,value,source,context,first_seen,confidence)"
            " VALUES(?,?,'threatfox','family','time',100)",
            [("url", f"https://{host}/profiles/1"), ("domain", host)],
        )
        conn.execute(
            "INSERT INTO findings(dedupe_key,module,severity,title,entity_ref,status,"
            " first_seen,last_seen,evidence) VALUES(?,'threatscan','high',?,?,?,'a','b',"
            " json_object('domain',?,'sources',json_array('threatfox'),"
            " 'indicators',json_array(json_object('context','family'))))",
            (host, f"DNS lookup of a known-bad domain: {host}", host, status, host),
        )
    upsert_many(conn, [Indicator("domain", "mixed.example", "urlhaus")])
    conn.executescript((db.MIGRATIONS_DIR / "031_url_scope.sql").read_text())
    decisions = {r[0]: (r[1], r[2]) for r in conn.execute(
        "SELECT entity_ref,status,auto_resolved FROM findings")}
    assert decisions["steamcommunity.com"] == ("resolved", 1)
    assert decisions["other.example"] == ("acknowledged", 0)
    assert decisions["mixed.example"] == ("new", 0)
    assert IndicatorMatcher(conn).match_domain("mixed.example")


def test_hash_normalisation():
    assert normalize_value("sha256", SHA.upper()) == SHA
    assert normalize_value("md5", "b" * 32) == "b" * 32
    assert normalize_value("sha256", "not-a-hash") is None
    assert normalize_value("sha256", "a" * 40) is None
    assert normalize_value("md5", "z" * 32) is None


def test_ip_normalisation_rejects_non_global():
    assert normalize_value("ipv4", "8.8.8.8") == "8.8.8.8"
    assert normalize_value("ipv4", "192.168.1.1") is None
    assert normalize_value("ipv4", "127.0.0.1") is None
    assert normalize_value("ipv4", "10.1.2.3") is None
    assert normalize_value("ipv4", "169.254.1.1") is None
    assert normalize_value("ipv4", "224.0.0.1") is None
    assert normalize_value("ipv6", "2001:4860:4860::8888") == "2001:4860:4860::8888"
    assert normalize_value("ipv6", "fe80::1") is None


def test_ip_family_must_match():
    assert normalize_value("ipv4", "2001:4860:4860::8888") is None
    assert normalize_value("ipv6", "8.8.8.8") is None


def test_matchable_ip_helper():
    assert is_matchable_ip("1.1.1.1")
    assert not is_matchable_ip("::1")
    assert not is_matchable_ip("not-an-ip")


def test_domain_normalisation():
    assert normalize_value("domain", "Evil.Example.") == "evil.example"
    assert normalize_value("domain", "*.evil.example") == "evil.example"
    assert normalize_value("domain", "http://evil.example") is None
    assert normalize_value("domain", "8.8.8.8") is None
    assert normalize_value("domain", "not a domain") is None


def test_url_normalisation_and_host_expansion():
    assert normalize_value("url", "HTTPS://Evil.example/path") == "https://evil.example/path"
    assert normalize_value("url", "evil.example/path") is None

    items = expand(Indicator(type="url", value="https://evil.example/x", source="otx", confidence=50))
    assert {item.type for item in items} == {"url", "url_host"}
    assert any(item.type == "url_host" and item.value == "evil.example" for item in items)


def test_upsert_is_idempotent_and_keeps_first_seen(conn):
    first = [Indicator(type="sha256", value=SHA, source="otx", context="pulse", confidence=40,
                       first_seen="2026-01-01T00:00:00+00:00")]
    assert upsert_many(conn, first) == 1
    second = [Indicator(type="sha256", value=SHA, source="otx", context="pulse", confidence=90)]
    upsert_many(conn, second)

    rows = list(conn.execute("SELECT * FROM indicators"))
    assert len(rows) == 1
    assert rows[0]["confidence"] == 90
    assert rows[0]["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert counts(conn) == {"sha256": 1}


def test_upsert_skips_unusable_values(conn):
    assert upsert_many(conn, [Indicator(type="ipv4", value="192.168.0.1", source="otx")]) == 0
    assert upsert_many(conn, [Indicator(type="bogus", value="x", source="otx")]) == 0


def test_expire_removes_only_old_rows(conn):
    upsert_many(conn, [Indicator(type="domain", value="old.example", source="otx")], ttl_days=1)
    upsert_many(conn, [Indicator(type="domain", value="new.example", source="otx")], ttl_days=90)

    past = (datetime.now(UTC) - timedelta(days=2)).isoformat(timespec="seconds")
    removed = expire(conn, now=past)
    assert removed == 0

    future = (datetime.now(UTC) + timedelta(days=30)).isoformat(timespec="seconds")
    assert expire(conn, now=future) == 1
    remaining = [row["value"] for row in conn.execute("SELECT value FROM indicators")]
    assert remaining == ["new.example"]


def test_severity_policy():
    assert severity_for([]) == ("info", False)
    assert severity_for([{"source": "otx", "confidence": 30}]) == ("medium", False)
    assert severity_for([{"source": "otx", "confidence": HIGH_CONFIDENCE}]) == ("high", True)
    assert severity_for(
        [{"source": "otx", "confidence": 10}, {"source": "feodo", "confidence": 10}]
    ) == ("high", True)


def test_matcher_matches_hashes_ips_and_domains(conn):
    upsert_many(
        conn,
        [
            Indicator(type="sha256", value=SHA, source="otx", context="pulse", confidence=80),
            Indicator(type="ipv4", value="8.8.8.8", source="feodo", context="c2", confidence=90),
            Indicator(type="domain", value="evil.example", source="otx", context="pulse"),
        ],
    )
    matcher = IndicatorMatcher(conn)
    assert matcher.total == 3
    assert matcher.match_hash(SHA)[0]["source"] == "otx"
    assert matcher.match_hash(SHA.upper())[0]["context"] == "pulse"
    assert matcher.match_ip("8.8.8.8")[0]["context"] == "c2"


def test_matcher_domain_suffix_windows(conn):
    upsert_many(conn, [Indicator(type="domain", value="evil.example", source="otx")])
    matcher = IndicatorMatcher(conn)
    assert matcher.match_domain("evil.example")
    assert matcher.match_domain("login.evil.example")
    assert matcher.match_domain("EVIL.EXAMPLE.")
    assert not matcher.match_domain("notevil.example")
    assert not matcher.match_domain("example")


def test_matcher_ignores_expired(conn):
    upsert_many(conn, [Indicator(type="domain", value="stale.example", source="otx")], ttl_days=1)
    conn.execute("UPDATE indicators SET expires_at = '2000-01-01T00:00:00+00:00'")
    assert IndicatorMatcher(conn).total == 0
