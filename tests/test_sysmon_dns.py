"""Sysmon event 22 (DNS query) feeding the threat-scan DNS phase."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import threatscan
from hth.core.models import CollectorContext
from hth.intel.indicators import Indicator, IndicatorMatcher, upsert_many


def ctx_for(conn, payload) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=lambda script: json.dumps(payload),
    )


def test_steam_profile_does_not_trigger_dns_but_direct_threat_still_does(conn):
    name = "steamcommunity.com"
    payload = {"cache": [{"name": name, "data": "23.218.184.226"}], "cache_ok": True,
               "sysmon_present": False, "sysmon": []}
    upsert_many(conn, [Indicator("url", f"https://{name}/profiles/1", "threatfox", "win.vidar", 100)])
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert status == "ok" and not findings
    upsert_many(conn, [Indicator("domain", name, "threatfox", "win.vidar", 100)])
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert len(findings) == 1 and findings[0].severity == "high"


def test_sysmon_dns_queries_are_recorded_and_matched(conn):
    upsert_many(
        conn,
        [
            Indicator(
                type="domain",
                value="bad.example",
                source="test",
                context="TestFamily",
                confidence=90,
            )
        ],
    )
    payload = {
        "cache": [{"name": "cache.example", "data": "1.1.1.1"}],
        "cache_ok": True,
        "sysmon_present": True,
        "sysmon": [
            {
                "name": "bad.example",
                "data": "type: 5;2.2.2.2;",
                "image": r"C:\Program Files\Google\Chrome\chrome.exe",
                "time": "2026-12-13T00:00:00+00:00",
            }
        ],
    }
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert status == "ok"
    assert len(findings) == 1
    assert "bad.example" in findings[0].title
    rows = {
        row["name"]: row["resolved_ip"]
        for row in conn.execute("SELECT name, resolved_ip FROM dns_history")
    }
    assert rows["cache.example"] == "1.1.1.1"
    assert rows["bad.example"] == "2.2.2.2"


def test_sysmon_alone_is_enough_when_the_cache_fails(conn):
    payload = {
        "cache": [],
        "cache_ok": False,
        "sysmon_present": True,
        "sysmon": [{"name": "only.example", "data": "3.3.3.3"}],
    }
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert findings == []
    assert status == "ok"
    assert conn.execute("SELECT COUNT(*) FROM dns_history").fetchone()[0] == 1


def test_both_sources_unavailable_is_unavailable(conn):
    payload = {
        "cache": [],
        "cache_ok": False,
        "sysmon_present": False,
        "sysmon": [],
    }
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert findings == []
    assert status == "unavailable"


def test_first_ip_handles_sysmon_query_results():
    assert threatscan._first_ip("type: 5;::ffff:104.18.32.47;") == "104.18.32.47"
    assert threatscan._first_ip("type: 5; 8.8.8.8;") == "8.8.8.8"
    assert threatscan._first_ip("") == ""


def test_shared_hosting_does_not_raise_a_finding(conn):
    from hth.intel.indicators import is_shared_hosting

    assert is_shared_hosting("github.com") is True
    assert is_shared_hosting("api.github.com") is True
    assert is_shared_hosting("notgithub.com") is False

    upsert_many(
        conn,
        [
            Indicator(
                type="domain",
                value="github.com",
                source="test",
                context="payload hosted on GitHub",
                confidence=100,
            )
        ],
    )
    payload = {
        "cache": [],
        "cache_ok": True,
        "sysmon_present": True,
        "sysmon": [
            {"name": "github.com", "data": "140.82.112.4"},
            {"name": "api.github.com", "data": "140.82.112.5"},
        ],
    }
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert status == "ok"
    assert findings == []
    # History is still recorded; only the finding is suppressed.
    assert conn.execute("SELECT COUNT(*) FROM dns_history").fetchone()[0] == 2


def test_invalid_dns_names_are_ignored(conn):
    payload = {
        "cache": [],
        "cache_ok": True,
        "sysmon_present": True,
        "sysmon": [
            {"name": "true", "data": "-"},
            {"name": "wpad", "data": "-"},
            {"name": "valid.example", "data": "1.2.3.4"},
        ],
    }
    findings, status = threatscan._scan_dns(ctx_for(conn, payload), IndicatorMatcher(conn))
    assert status == "ok"
    assert findings == []
    names = {row["name"] for row in conn.execute("SELECT name FROM dns_history")}
    assert names == {"valid.example"}
