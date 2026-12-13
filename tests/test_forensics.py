"""Execution forensics: USB history and the Amcache parser contract."""

from __future__ import annotations

from hth import config
from hth.collectors import forensics
from hth.core.models import CollectorContext


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )


# --------------------------------------------------------------------------
# USB
# --------------------------------------------------------------------------


def test_new_usb_device_is_low_severity(conn):
    findings = forensics.sync_usb(
        ctx_for(conn),
        [{"instance_id": "Disk&Ven_SanDisk\\1234", "vendor": "SanDisk", "product": "SanDisk"}],
    )
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert "New USB storage device" in findings[0].title
    assert conn.execute("SELECT COUNT(*) FROM usb_devices").fetchone()[0] == 1


def test_known_usb_device_is_not_reported_again(conn):
    entry = {"instance_id": "Disk&Ven_X\\1", "vendor": "X", "product": "X"}
    forensics.sync_usb(ctx_for(conn), [entry])
    assert forensics.sync_usb(ctx_for(conn), [entry]) == []


# --------------------------------------------------------------------------
# Amcache
# --------------------------------------------------------------------------


def test_sha1_is_extracted_from_the_fileid_format():
    sha1 = "a" * 40
    assert forensics._sha1_from_fileid(f"0000{sha1}") == sha1
    assert forensics._sha1_from_fileid("0000" + sha1.upper()) == sha1
    assert forensics._sha1_from_fileid("") is None
    assert forensics._sha1_from_fileid("no hash here") is None


def test_read_amcache_tolerates_a_bad_hive(tmp_path):
    bogus = tmp_path / "broken.hve"
    bogus.write_bytes(b"not a registry hive")
    assert forensics.read_amcache(bogus) == []


def test_copy_hive_reports_missing_source(tmp_path):
    path, error = forensics._copy_hive(str(tmp_path / "nope.hve"))
    assert path is None
    assert error and "not present" in error


def test_copy_hive_treats_permission_denied_as_a_message(monkeypatch, tmp_path):
    from pathlib import Path

    def denied(self):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(Path, "is_file", denied)
    path, error = forensics._copy_hive(str(tmp_path / "Amcache.hve"))
    assert path is None
    assert error and "administrator" in error


def test_sync_amcache_flags_programs_run_from_temp(conn):
    records = [
        {
            "path": r"C:\Users\bob\AppData\Local\Temp\dropper.exe",
            "sha1": "b" * 40,
            "publisher": None,
            "first_run": "2026-01-01",
        },
        {
            "path": r"C:\Program Files\App\app.exe",
            "sha1": "c" * 40,
            "publisher": "Acme",
            "first_run": "2026-01-02",
        },
    ]
    findings = forensics.sync_amcache(ctx_for(conn), records)
    assert len(findings) == 1
    assert "temporary folder" in findings[0].title
    assert conn.execute("SELECT COUNT(*) FROM execution_artifacts").fetchone()[0] == 2


def test_sync_amcache_does_not_flag_files_that_still_exist(conn, tmp_path):
    existing = tmp_path / "tool.exe"
    existing.write_bytes(b"MZ")
    findings = forensics.sync_amcache(
        ctx_for(conn),
        [{"path": str(existing), "sha1": None, "publisher": None, "first_run": None}],
    )
    assert findings == []


# --------------------------------------------------------------------------
# Job handler
# --------------------------------------------------------------------------


def test_run_without_amcache(conn, monkeypatch):
    monkeypatch.setattr(forensics, "usb_entries", lambda: [])
    result = forensics.run(ctx_for(conn), {"amcache": False})
    assert result.items == 0
    assert any("Prefetch and ShimCache" in note for note in result.notes)


def test_run_survives_registry_failure(conn, monkeypatch):
    def boom():
        raise OSError("registry access denied")

    monkeypatch.setattr(forensics, "usb_entries", boom)
    result = forensics.run(ctx_for(conn), {"amcache": False})
    assert any("USB history" in item for item in result.unavailable)


def test_stats(conn):
    forensics.sync_usb(ctx_for(conn), [{"instance_id": "A\\1", "vendor": "v", "product": "p"}])
    stats = forensics.stats(conn)
    assert stats["usb"] == 1
