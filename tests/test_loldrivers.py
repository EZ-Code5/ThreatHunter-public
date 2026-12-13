"""LOLDrivers cache, download and security-baseline matching."""

from __future__ import annotations

import hashlib
import json

import httpx
from hth import config
from hth.collectors import driver_intel, security_baseline
from hth.core.models import CollectorContext
from hth.intel import loldrivers

SAMPLE = [
    {
        "Id": "abc",
        "Tags": ["evil.sys"],
        "Category": "vulnerable driver",
        "Verified": "TRUE",
        "MitreID": "T1068",
        "Commands": {"Usecase": "Elevate privileges", "Description": "test driver"},
        "KnownVulnerableSamples": [
            {"SHA256": "a" * 64},
            {"SHA256": "b" * 64},
        ],
    },
    {
        "Id": "def",
        "Tags": ["other.sys"],
        "Category": "malicious",
        "Verified": "FALSE",
        "KnownVulnerableSamples": [{"SHA256": "c" * 64}],
    },
    {"Tags": ["ignored.sys"], "KnownVulnerableSamples": [{"SHA256": "not-a-hash"}]},
]


def paths_for(tmp_path):
    return config.Paths(tmp_path)


def test_build_cache_keeps_only_sha256_and_metadata():
    data = loldrivers.build_cache(SAMPLE, now="2026-12-12T00:00:00+00:00")
    drivers = data["drivers"]
    assert set(drivers) == {"a" * 64, "b" * 64, "c" * 64}
    assert drivers["a" * 64]["name"] == "evil.sys"
    assert drivers["a" * 64]["verified"] is True
    assert drivers["a" * 64]["mitre"] == "T1068"
    assert drivers["c" * 64]["verified"] is False
    assert data["updated_at"] == "2026-12-12T00:00:00+00:00"


def test_save_load_and_lookup_round_trip(tmp_path):
    paths = paths_for(tmp_path)
    count = loldrivers.save_cache(SAMPLE, paths=paths)
    assert count == 3
    stats = loldrivers.stats(paths)
    assert stats["available"] is True
    assert stats["hashes"] == 3
    assert loldrivers.lookup("a" * 64, paths=paths)["name"] == "evil.sys"
    assert loldrivers.lookup("A" * 64, paths=paths)["name"] == "evil.sys"
    assert loldrivers.lookup("d" * 64, paths=paths) is None


def test_corrupt_cache_is_unavailable(tmp_path):
    paths = paths_for(tmp_path)
    loldrivers.cache_path(paths).parent.mkdir(parents=True)
    loldrivers.cache_path(paths).write_text("{not json", encoding="utf-8")
    assert loldrivers.load_cache(paths) == {}
    assert loldrivers.stats(paths)["available"] is False


def test_fetch_parses_the_provider_json():
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=SAMPLE))
    assert loldrivers.fetch(transport=transport) == SAMPLE


def test_fetch_rejects_a_non_list():
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"drivers": []}))
    try:
        loldrivers.fetch(transport=transport)
    except ValueError as exc:
        assert "shape" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("a non-list payload must be rejected")


def test_driver_intel_job_saves_the_cache(tmp_path, monkeypatch, conn):
    paths = paths_for(tmp_path)
    monkeypatch.setattr(loldrivers, "fetch", lambda: SAMPLE)
    ctx = CollectorContext(conn=conn, paths=paths, settings={})
    result = driver_intel.run(ctx, {})
    assert result.items == 3
    assert result.notes and "3" in result.notes[0]
    assert loldrivers.stats(paths)["hashes"] == 3


def test_driver_intel_download_failure_is_reported(tmp_path, conn, monkeypatch):
    paths = paths_for(tmp_path)

    def boom():
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(loldrivers, "fetch", boom)
    ctx = CollectorContext(conn=conn, paths=paths, settings={})
    result = driver_intel.run(ctx, {})
    assert result.items == 0
    assert result.unavailable and "offline" in result.unavailable[0]


def test_vulnerable_driver_match_raises_one_medium_finding(tmp_path, conn):
    paths = paths_for(tmp_path)
    digest = hashlib.sha256(b"real-driver-bytes").hexdigest()
    sample = [
        {
            "Tags": ["evil.sys"],
            "Category": "vulnerable driver",
            "Verified": "TRUE",
            "MitreID": "T1068",
            "KnownVulnerableSamples": [{"SHA256": digest}],
        }
    ]
    loldrivers.save_cache(sample, paths=paths)
    target = tmp_path / "evil.sys"
    target.write_bytes(b"real-driver-bytes")

    findings = []
    ctx = CollectorContext(conn=conn, paths=paths, settings={})
    assert security_baseline._eval_vulnerable_drivers(
        ctx, findings, {"evil": str(target)}
    )
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "evil.sys" in findings[0].title
    row = conn.execute(
        "SELECT status, detail FROM security_state WHERE check_name = 'vulnerable_driver'"
    ).fetchone()
    assert row["status"] == "fail"
    assert "evil.sys" in row["detail"]


def test_missing_driver_database_is_unavailable_not_clean(tmp_path, conn):
    paths = paths_for(tmp_path)
    ctx = CollectorContext(conn=conn, paths=paths, settings={})
    findings = []
    assert not security_baseline._eval_vulnerable_drivers(ctx, findings, {"evil": "C:\\x.sys"})
    assert findings == []
    row = conn.execute(
        "SELECT status, detail FROM security_state WHERE check_name = 'vulnerable_driver'"
    ).fetchone()
    assert row["status"] == "unavailable"
    assert json.loads(row["detail"])["reason"] == "driver database not downloaded"


def test_known_driver_is_not_flagged(tmp_path, conn):
    paths = paths_for(tmp_path)
    loldrivers.save_cache(SAMPLE, paths=paths)
    target = tmp_path / "clean.sys"
    target.write_bytes(b"not-in-the-database")

    findings = []
    ctx = CollectorContext(conn=conn, paths=paths, settings={})
    assert security_baseline._eval_vulnerable_drivers(
        ctx, findings, {"clean": str(target)}
    )
    assert findings == []
    row = conn.execute(
        "SELECT status FROM security_state WHERE check_name = 'vulnerable_driver'"
    ).fetchone()
    assert row["status"] == "ok"
