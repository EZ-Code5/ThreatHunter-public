"""File checker: verdict policy, storage and the temporary-upload contract."""

from __future__ import annotations

import hashlib

import pytest
from hth import config
from hth.collectors import filecheck
from hth.collectors.filescan import FileAnalysis
from hth.core import watchlist
from hth.core.models import CollectorContext
from hth.intel.base import HashIntel


def analysis(**overrides) -> FileAnalysis:
    defaults = dict(
        path=r"C:\tmp\sample.exe",
        size=1024,
        mtime=0.0,
        sha256="a" * 64,
        sha1="b" * 40,
        md5="c" * 32,
        filetype="PE executable",
        is_pe=True,
    )
    defaults.update(overrides)
    return FileAnalysis(**defaults)


def vt(positives: int, total: int = 70) -> HashIntel:
    return HashIntel(
        source="virustotal", status="ok", found=True, positives=positives, total=total
    )


def mb(family: str = "Emotet") -> HashIntel:
    return HashIntel(source="malwarebazaar", status="ok", found=True, family=family)


# --------------------------------------------------------------------------
# Verdict policy
# --------------------------------------------------------------------------


def test_malwarebazaar_hit_is_malicious():
    verdict = filecheck.decide(analysis(), sig_status="valid", vt=None, mb=mb())
    assert verdict.level == "malicious"
    assert any("MalwareBazaar" in reason for reason in verdict.reasons)


def test_three_or_more_engines_is_malicious():
    assert filecheck.decide(analysis(), sig_status=None, vt=vt(3), mb=None).level == "malicious"


def test_one_engine_is_only_suspicious():
    verdict = filecheck.decide(analysis(), sig_status=None, vt=vt(1), mb=None)
    assert verdict.level == "suspicious"


def test_invalid_signature_is_suspicious():
    assert filecheck.decide(analysis(), sig_status="invalid", vt=None, mb=None).level == "suspicious"


def test_unsigned_in_user_writable_folder_is_suspicious():
    verdict = filecheck.decide(
        analysis(path=r"C:\Users\bob\Downloads\x.exe"),
        sig_status="unsigned",
        vt=None,
        mb=None,
        user_writable=True,
    )
    assert verdict.level == "suspicious"


def test_unsigned_script_in_temp_is_not_suspicious():
    """Scripts never carry Authenticode signatures; that must not be a finding."""
    verdict = filecheck.decide(
        analysis(path=r"C:\Users\bob\AppData\Local\Temp\run.ps1", filetype="script (PowerShell)", is_pe=False),
        sig_status=None,
        vt=None,
        mb=None,
        user_writable=True,
    )
    assert verdict.level == "unknown"


def test_clean_needs_positive_evidence():
    assert filecheck.decide(analysis(), sig_status="valid", vt=None, mb=None).level == "clean"
    zero = HashIntel(source="virustotal", status="ok", found=True, positives=0, total=70)
    assert filecheck.decide(analysis(), sig_status=None, vt=zero, mb=None).level == "clean"


def test_nothing_known_is_unknown():
    assert filecheck.decide(analysis(), sig_status=None, vt=None, mb=None).level == "unknown"


def test_verdict_is_notable_only_when_actionable():
    assert filecheck.Verdict("malicious").is_notable
    assert filecheck.Verdict("suspicious").is_notable
    assert not filecheck.Verdict("clean").is_notable
    assert not filecheck.Verdict("unknown").is_notable


# --------------------------------------------------------------------------
# run()
# --------------------------------------------------------------------------


@pytest.fixture()
def ctx(conn, monkeypatch):
    monkeypatch.setattr(filecheck, "resolve_signatures", lambda *args, **kwargs: {})
    monkeypatch.setattr(filecheck, "_providers", lambda settings: (None, None))
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={"scan_size_limit_mb": 64},
        run_powershell=None,
        run_command=None,
    )


def test_run_stores_hashes_and_type(ctx, tmp_path):
    target = tmp_path / "sample.exe"
    e_lfanew = 0x40
    header = bytearray(b"MZ" + b"\x00" * 0x3A)
    header += e_lfanew.to_bytes(4, "little")
    while len(header) < e_lfanew:
        header += b"\x00"
    header += b"PE\x00\x00"
    payload = bytes(header) + b"\x00" * 200
    target.write_bytes(payload)

    result = filecheck.run(ctx, {"path": str(target)})
    assert result.items == 1

    row = ctx.conn.execute("SELECT * FROM file_checks").fetchone()
    assert row["sha256"] == hashlib.sha256(payload).hexdigest()
    assert row["md5"] == hashlib.md5(payload).hexdigest()  # noqa: S324 - matching a hash, not securing
    assert row["filetype"] == "PE executable"
    assert row["verdict"] in {"unknown", "clean"}


def test_watchlist_hit_is_reported(ctx, tmp_path):
    target = tmp_path / "watched.bin"
    target.write_bytes(b"watch this file")
    digest = hashlib.sha256(b"watch this file").hexdigest()
    watchlist.add(ctx.conn, "hash", digest, "manual check")
    watchlist.add(ctx.conn, "path", str(target), "same path")
    result = filecheck.run(ctx, {"path": str(target)})
    titles = [finding.title for finding in result.findings]
    assert any("Local watchlist hit" in title for title in titles)
    row = ctx.conn.execute("SELECT match_count FROM watchlist LIMIT 1").fetchone()
    assert row["match_count"] >= 1


def test_malicious_result_raises_one_escalated_finding(conn, monkeypatch, tmp_path):
    class FakeVT:
        def lookup_hash(self, sha256: str) -> HashIntel:
            return vt(9)

    monkeypatch.setattr(filecheck, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(filecheck, "_providers", lambda settings: (FakeVT(), None))

    target = tmp_path / "bad.exe"
    target.write_bytes(b"MZ" + b"\x00" * 64)
    context = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )
    result = filecheck.run(context, {"path": str(target)})

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == "high"
    assert finding.escalate, "confirmed malware must be allowed to reach High"


def test_temporary_upload_copy_is_deleted(ctx, tmp_path):
    target = tmp_path / "upload.bin"
    target.write_bytes(b"hello")
    filecheck.run(ctx, {"path": str(target), "temporary": True})
    assert not target.exists(), "the app's own transient copy must not be left behind"


def test_missing_path_raises(ctx, tmp_path):
    with pytest.raises(FileNotFoundError):
        filecheck.run(ctx, {"path": str(tmp_path / "nope.bin")})


def test_empty_path_raises(ctx):
    with pytest.raises(ValueError):
        filecheck.run(ctx, {"path": "  "})


def test_lookup_uses_the_cache(conn, monkeypatch):
    calls = []

    class CountingVT:
        def lookup_hash(self, sha256: str) -> HashIntel:
            calls.append(sha256)
            return vt(0)

    monkeypatch.setattr(filecheck, "resolve_signatures", lambda *a, **k: {})
    monkeypatch.setattr(filecheck, "_providers", lambda settings: (CountingVT(), None))
    context = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )
    sha = "d" * 64
    first = filecheck._lookup(context, sha, CountingVT(), "virustotal")
    second = filecheck._lookup(context, sha, CountingVT(), "virustotal")
    assert first is not None and second is not None
    assert len(calls) == 1, "a cached hash must not be looked up twice"
