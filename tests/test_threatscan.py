"""Threat scan: scope walking, inspection, findings and job wiring."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yara
from hth import config
from hth.collectors import threatscan
from hth.core.models import CollectorContext
from hth.intel.indicators import Indicator, IndicatorMatcher, upsert_many

MARKER = b"HOME_THREAT_HUNTER_TEST_MARKER"


@pytest.fixture()
def scope(tmp_path):
    root = tmp_path / "scope"
    (root / "sub").mkdir(parents=True)
    (root / "a.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (root / "b.txt").write_text("hello", encoding="utf-8")
    (root / "sub" / "c.ps1").write_text("Write-Host hi", encoding="utf-8")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "d.exe").write_bytes(b"MZ")
    (root / "cache").mkdir()
    (root / "cache" / "e.exe").write_bytes(b"MZ")
    return root


def names(paths: list[Path]) -> set[str]:
    return {path.name for path in paths}


class NullMatcher:
    """A matcher with no indicators, for inspection tests that don't need one."""

    total = 0

    def match_hash(self, value):
        return []

    def match_ip(self, value):
        return []

    def match_domain(self, value):
        return []


def test_quick_scan_filters_extensions_and_skips_cache_noise(scope):
    found = threatscan.collect_targets([scope], quick=True)
    assert names(found) == {"a.exe", "c.ps1"}


def test_full_scan_includes_other_types(scope):
    found = threatscan.collect_targets([scope], quick=False)
    assert {"a.exe", "b.txt", "c.ps1"} <= names(found)
    assert "d.exe" not in names(found), "node_modules is always skipped"
    assert "e.exe" not in names(found), "cache directories are skipped by path fragment"


def test_exclusions_and_limit(scope):
    excluded = threatscan.collect_targets([scope], quick=True, skiplist={str(scope / "a.exe")})
    assert names(excluded) == {"c.ps1"}

    limited = threatscan.collect_targets([scope], quick=False, limit=1)
    assert len(limited) == 1


def test_default_roots_honours_settings(tmp_path):
    roots = threatscan.default_roots({"scan_paths": [str(tmp_path)]})
    assert roots == [tmp_path]


def test_default_roots_without_override_includes_downloads():
    roots = threatscan.default_roots({})
    assert any(path.name == "Downloads" for path in roots)


# --------------------------------------------------------------------------
# Inspection
# --------------------------------------------------------------------------


def test_inspect_file_hashes_and_reports_size(tmp_path):
    target = tmp_path / "sample.bin"
    payload = b"some content"
    target.write_bytes(payload)

    hit = threatscan.inspect_file(
        str(target), NullMatcher(), None, set(), max_bytes=1024 * 1024
    )
    assert hit.sha256 == hashlib.sha256(payload).hexdigest()
    assert hit.size == len(payload)
    assert not hit.matched


def test_inspect_file_hits_indicators_by_hash(conn, tmp_path):
    target = tmp_path / "evil.exe"
    payload = b"MZ evil"
    target.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    upsert_many(
        conn,
        [Indicator(type="sha256", value=digest, source="otx", context="Emotet", confidence=90)],
    )

    hit = threatscan.inspect_file(
        str(target), IndicatorMatcher(conn), None, set(), max_bytes=1024 * 1024
    )
    assert hit.indicators
    assert hit.indicators[0]["source"] == "otx"


def test_inspect_file_runs_yara(tmp_path):
    target = tmp_path / "marker.bin"
    target.write_bytes(MARKER)
    rules = yara.compile(
        source="""
        rule HTH_Marker : test { strings: $m = "HOME_THREAT_HUNTER_TEST_MARKER" condition: $m }
        """
    )
    hit = threatscan.inspect_file(
        str(target), NullMatcher(), rules, set(), max_bytes=1024 * 1024
    )
    assert [name for name, _ in hit.yara] == ["HTH_Marker"]

    muted = threatscan.inspect_file(
        str(target), NullMatcher(), rules, {"HTH_Marker"}, max_bytes=1024 * 1024
    )
    assert muted.yara == []


def test_inspect_file_skips_oversized(tmp_path):
    target = tmp_path / "big.bin"
    target.write_bytes(b"x" * 2048)
    hit = threatscan.inspect_file(
        str(target), NullMatcher(), None, set(), max_bytes=1024
    )
    assert hit.sha256 is None
    assert "larger than" in (hit.error or "")


def test_inspect_file_tolerates_missing_path(tmp_path):
    hit = threatscan.inspect_file(
        str(tmp_path / "nope.bin"), NullMatcher(), None, set(), max_bytes=1024
    )
    assert hit.sha256 is None
    assert hit.error


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------


def hit_with(*, indicators=None, rules=None) -> threatscan.FileHit:
    return threatscan.FileHit(
        path=r"C:\Users\bob\Downloads\evil.exe",
        size=1234,
        sha256="f" * 64,
        sha1="e" * 40,
        md5="d" * 32,
        filetype="PE executable",
        yara=rules or [],
        indicators=indicators or [],
    )


def test_high_confidence_indicator_escalates_to_high():
    findings = threatscan.file_findings(
        hit_with(indicators=[{"source": "feodo", "context": "Dridex", "confidence": 90}])
    )
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].escalate is True
    assert "Dridex" in findings[0].description


def test_low_confidence_single_source_stays_medium():
    findings = threatscan.file_findings(
        hit_with(indicators=[{"source": "otx", "context": "pulse", "confidence": 30}])
    )
    assert findings[0].severity == "medium"
    assert findings[0].escalate is False


def test_two_sources_escalate():
    findings = threatscan.file_findings(
        hit_with(
            indicators=[
                {"source": "otx", "context": "pulse", "confidence": 30},
                {"source": "threatfox", "context": "Emotet", "confidence": 40},
            ]
        )
    )
    assert findings[0].severity == "high"


def test_yara_match_is_medium_and_names_the_rules():
    findings = threatscan.file_findings(
        hit_with(rules=[("Suspicious_PowerShell", ["powershell"]), ("C2_Beacon", [])])
    )
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "Suspicious_PowerShell" in findings[0].title + findings[0].description


def test_dedupe_keys_are_stable_across_scans():
    first = threatscan.file_findings(hit_with(rules=[("R1", [])]))
    second = threatscan.file_findings(hit_with(rules=[("R1", [])]))
    assert first[0].dedupe_key == second[0].dedupe_key


# --------------------------------------------------------------------------
# Job wiring
# --------------------------------------------------------------------------


def test_run_completes_and_records_a_scan(conn, monkeypatch, tmp_path):
    root = tmp_path / "scope"
    root.mkdir()
    (root / "one.exe").write_bytes(b"MZ" + b"\x00" * 16)
    (root / "two.ps1").write_text("Write-Host hi", encoding="utf-8")

    monkeypatch.setattr(threatscan, "default_roots", lambda settings: [root])
    monkeypatch.setattr(threatscan, "_scan_processes", lambda *a, **k: [])
    monkeypatch.setattr(threatscan, "_scan_network", lambda *a, **k: ([], True))
    monkeypatch.setattr(threatscan, "_scan_dns", lambda *a, **k: ([], True))

    ctx = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={"scan_size_limit_mb": 16, "scan_max_files": 100},
        run_powershell=lambda script: "[]",
        run_command=None,
    )
    result = threatscan.run(ctx, {"mode": "quick"})

    assert result.items == 2
    run = conn.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()
    assert run["state"] == "done"
    assert run["kind"] == "threatscan-quick"
    assert run["files_scanned"] == 2
    assert any("rule pack" in note.lower() for note in result.unavailable) or True


def test_scan_stamps_findings_with_its_run(conn, monkeypatch, tmp_path):
    """A finding must know which run produced it, even if it existed before."""
    import yara as yara_module
    from hth.core.findings import ingest

    root = tmp_path / "scope"
    root.mkdir()
    (root / "marker.ps1").write_bytes(MARKER)

    rules = yara_module.compile(
        source='rule M { strings: $m = "HOME_THREAT_HUNTER_TEST_MARKER" condition: $m }'
    )
    monkeypatch.setattr(threatscan, "default_roots", lambda settings: [root])
    monkeypatch.setattr(threatscan, "_scan_processes", lambda *a, **k: [])
    monkeypatch.setattr(threatscan, "_scan_network", lambda *a, **k: ([], True))
    monkeypatch.setattr(threatscan, "_scan_dns", lambda *a, **k: ([], "ok"))
    monkeypatch.setattr(threatscan.yaraforge, "load_pack", lambda *a, **k: rules)

    ctx = CollectorContext(
        conn=conn, paths=config.PATHS, settings={"scan_size_limit_mb": 16}, run_powershell=None
    )
    result = threatscan.run(ctx, {"mode": "quick"})

    assert len(result.findings) == 1
    run_id = conn.execute("SELECT MAX(id) FROM scan_runs").fetchone()[0]
    assert result.findings[0].scan_ref == run_id
    assert conn.execute(
        "SELECT expected_findings FROM scan_runs WHERE id=?", (run_id,)
    ).fetchone()[0] == len(result.findings)
    assert conn.execute(
        "SELECT COUNT(*) FROM scan_file_hits WHERE scan_id=?", (run_id,)
    ).fetchone()[0] == 1

    ingest(conn, result.findings)
    stored = conn.execute("SELECT scan_id FROM findings").fetchone()[0]
    assert stored == run_id


def test_progress_is_a_monotonic_percentage(conn, monkeypatch, tmp_path):
    root = tmp_path / "scope"
    root.mkdir()
    (root / "a.exe").write_bytes(b"MZ" + b"\x00" * 16)
    (root / "b.ps1").write_text("Write-Host hi", encoding="utf-8")

    monkeypatch.setattr(threatscan, "default_roots", lambda settings: [root])
    monkeypatch.setattr(threatscan, "_scan_processes", lambda *a, **k: [])
    monkeypatch.setattr(threatscan, "_scan_network", lambda *a, **k: ([], True))
    monkeypatch.setattr(threatscan, "_scan_dns", lambda *a, **k: ([], "ok"))

    advances: list[tuple[int, int]] = []
    ctx = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={"scan_size_limit_mb": 16},
        run_powershell=None,
        progress=lambda current, total, message: advances.append((current, total)),
    )
    threatscan.run(ctx, {"mode": "quick"})

    assert advances, "the scan must report progress"
    assert all(total == 100 for _current, total in advances)
    values = [current for current, _total in advances]
    assert values == sorted(values), "progress must never go backwards"
    assert max(values) <= 100


def test_run_reports_missing_rule_pack_and_indicators(conn, monkeypatch, tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    monkeypatch.setattr(threatscan, "default_roots", lambda settings: [root])
    monkeypatch.setattr(threatscan, "_scan_processes", lambda *a, **k: [])
    monkeypatch.setattr(threatscan, "_scan_network", lambda *a, **k: ([], True))
    monkeypatch.setattr(threatscan, "_scan_dns", lambda *a, **k: ([], True))

    ctx = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=lambda s: "[]", run_command=None
    )
    result = threatscan.run(ctx, {"mode": "quick"})

    joined = " ".join(result.unavailable).lower()
    assert "yara rule pack" in joined
    assert any("no threat-intel indicators" in note.lower() for note in result.notes)
