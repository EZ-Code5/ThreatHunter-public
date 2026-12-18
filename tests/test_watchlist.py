"""Local watchlist: normalisation, matching and scan integration."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import threatscan
from hth.core import watchlist
from hth.core.models import CollectorContext
from hth.intel.indicators import IndicatorMatcher


def test_normalise_and_add_each_kind(conn):
    assert watchlist.add(conn, "hash", "A" * 64) > 0
    assert watchlist.add(conn, "domain", "Bad.Example.") > 0
    assert watchlist.add(conn, "ip", "192.0.2.10") > 0
    assert watchlist.add(conn, "path", r"%TEMP%\evidence.exe") > 0
    rows = watchlist.rows(conn)
    assert len(rows) == 4
    assert {row["kind"] for row in rows} == {"hash", "domain", "ip", "path"}


def test_invalid_values_are_refused(conn):
    for kind, value in (
        ("hash", "not-a-hash"),
        ("domain", "not a domain"),
        ("ip", "999.1.1.1"),
        ("path", ""),
        ("kind", "x"),
    ):
        try:
            watchlist.add(conn, kind, value)
        except ValueError:
            continue
        raise AssertionError(f"{kind}={value!r} should be invalid")


def test_duplicate_updates_note(conn):
    first = watchlist.add(conn, "domain", "example.com", "first")
    second = watchlist.add(conn, "domain", "EXAMPLE.COM", "second")
    assert first == second
    row = conn.execute("SELECT note FROM watchlist WHERE id = ?", (first,)).fetchone()
    assert row["note"] == "second"


def test_local_matcher(conn, tmp_path):
    watchlist.add(conn, "domain", "bad.example")
    watchlist.add(conn, "ip", "192.0.2.10")
    watchlist.add(conn, "hash", "a" * 64)
    watchlist.add(conn, "path", str(tmp_path))
    watch = watchlist.load(conn)
    assert watch.match_domain("bad.example")
    assert watch.match_ip("192.0.2.10")
    assert watch.match_hash("A" * 64)
    assert watch.match_path(str(tmp_path / "child.exe"))
    assert watch.match_path(str(tmp_path.parent / "other.exe")) == []


def test_dns_watchlist_hit(conn):
    watchlist.add(conn, "domain", "watched.example", "from a browser tab")
    ctx = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=lambda script: json.dumps(
            {
                "cache": [],
                "cache_ok": True,
                "sysmon_present": False,
                "sysmon": [{"name": "watched.example", "data": "192.0.2.44"}],
            }
        ),
    )
    findings, status = threatscan._scan_dns(
        ctx, IndicatorMatcher(conn), watch=watchlist.load(conn)
    )
    assert status == "ok"
    assert len(findings) == 1
    assert "Local watchlist hit" in findings[0].title
    assert "watched.example" in findings[0].title
    row = conn.execute("SELECT match_count, last_matched FROM watchlist").fetchone()
    assert row["match_count"] == 1
    assert row["last_matched"]


def test_file_hash_and_path_watchlist_hits(conn, tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"watch me")
    import hashlib

    digest = hashlib.sha256(b"watch me").hexdigest()
    watchlist.add(conn, "hash", digest, "downloaded sample")
    watchlist.add(conn, "path", str(target), "same file")
    hit = threatscan.inspect_file(
        str(target),
        IndicatorMatcher(conn),
        None,
        set(),
        max_bytes=1024 * 1024,
        watch=watchlist.load(conn),
    )
    assert hit.sha256 == digest
    assert len(hit.watch) == 2
    findings = threatscan.file_findings(hit)
    assert len(findings) == 2
    assert all("Local watchlist hit" in finding.title for finding in findings)


def test_file_watch_changes_invalidate_the_file_cache(conn):
    from hth.core import scanstate, watchlist

    initial = scanstate.generation(conn)
    watchlist.add(conn, "domain", "test.example")
    assert scanstate.generation(conn) == initial
    ident = watchlist.add(conn, "hash", "a" * 64)
    watchlist.add(conn, "hash", "a" * 64, "new note")
    assert scanstate.generation(conn) == initial + 1
    assert watchlist.remove(conn, ident)
    assert scanstate.generation(conn) == initial + 2
