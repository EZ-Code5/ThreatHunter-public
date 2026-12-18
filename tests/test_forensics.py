"""Execution forensics: USB history and the Amcache parser contract."""

from __future__ import annotations

import sys
import types

import pytest
from hth import config
from hth.collectors import forensics
from hth.core.models import CollectorContext


class _Value:
    def __init__(self, name: str, value: object) -> None:
        self.name = name
        self.value = value


class _Subkey:
    def __init__(self, values: list[_Value]) -> None:
        self._values = values

    def get_values(self) -> list[_Value]:
        return self._values


class _Key:
    def __init__(self, subkeys: list[_Subkey]) -> None:
        self._subkeys = subkeys

    def iter_subkeys(self):
        return iter(self._subkeys)


def _install_fake_regipy(monkeypatch, key: _Key) -> None:
    class FakeHive:
        def __init__(self, path: str) -> None:
            self.path = path

        def get_key(self, path: str) -> _Key:
            return key

    module = types.ModuleType("regipy.registry")
    module.RegistryHive = FakeHive  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "regipy", types.ModuleType("regipy"))
    monkeypatch.setitem(sys.modules, "regipy.registry", module)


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


def test_read_amcache_reports_a_bad_hive(tmp_path, monkeypatch):
    class BrokenHive:
        def __init__(self, path: str) -> None:
            raise ValueError("not a registry hive")

    module = types.ModuleType("regipy.registry")
    module.RegistryHive = BrokenHive  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "regipy", types.ModuleType("regipy"))
    monkeypatch.setitem(sys.modules, "regipy.registry", module)
    bogus = tmp_path / "broken.hve"
    bogus.write_bytes(b"not a registry hive")
    with pytest.raises(forensics.AmcacheUnavailable, match="unreadable"):
        forensics.read_amcache(bogus)


def test_read_amcache_reports_a_missing_parser(tmp_path, monkeypatch):
    monkeypatch.delitem(sys.modules, "regipy.registry", raising=False)
    monkeypatch.setitem(sys.modules, "regipy", None)
    with pytest.raises(forensics.AmcacheUnavailable, match="parser unavailable"):
        forensics.read_amcache(tmp_path / "Amcache.hve")


def test_read_amcache_returns_empty_only_for_a_valid_empty_hive(tmp_path, monkeypatch):
    _install_fake_regipy(monkeypatch, _Key([]))
    assert forensics.read_amcache(tmp_path / "empty.hve") == []


def test_read_amcache_parses_file_entries(tmp_path, monkeypatch):
    sha1 = "a" * 40
    subkey = _Subkey(
        [
            _Value("LowerCaseLongPath", r"C:\Users\bob\AppData\Local\Temp\drop.exe"),
            _Value("FileId", f"0000{sha1}"),
            _Value("Publisher", "Acme"),
        ]
    )
    _install_fake_regipy(monkeypatch, _Key([subkey]))
    assert forensics.read_amcache(tmp_path / "Amcache.hve") == [
        {
            "path": r"C:\Users\bob\AppData\Local\Temp\drop.exe",
            "name": None,
            "publisher": "Acme",
            "sha1": sha1,
            "first_run": None,
        }
    ]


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


def _usb_entry() -> dict[str, str]:
    return {"instance_id": "Disk&Ven_X\\1", "vendor": "X", "product": "X"}


def test_run_keeps_usb_when_amcache_is_unavailable(conn, monkeypatch, tmp_path):
    copy = tmp_path / "copy.hve"
    copy.write_bytes(b"x")
    monkeypatch.setattr(forensics, "usb_entries", lambda: [_usb_entry()])
    monkeypatch.setattr(forensics, "_copy_hive", lambda: (copy, None))

    def unavailable(path):
        raise forensics.AmcacheUnavailable("Amcache parser unavailable (regipy: ImportError)")

    monkeypatch.setattr(forensics, "read_amcache", unavailable)
    result = forensics.run(ctx_for(conn), {})
    assert len(result.findings) == 1
    assert "New USB storage device" in result.findings[0].title
    assert any("parser unavailable" in item for item in result.unavailable)
    assert not any("no application records" in note for note in result.notes)
    assert conn.execute("SELECT COUNT(*) FROM usb_devices").fetchone()[0] == 1
    assert not copy.exists()


def test_run_keeps_usb_for_a_valid_empty_amcache(conn, monkeypatch, tmp_path):
    copy = tmp_path / "copy.hve"
    copy.write_bytes(b"x")
    monkeypatch.setattr(forensics, "usb_entries", lambda: [_usb_entry()])
    monkeypatch.setattr(forensics, "_copy_hive", lambda: (copy, None))
    monkeypatch.setattr(forensics, "read_amcache", lambda path: [])
    result = forensics.run(ctx_for(conn), {})
    assert len(result.findings) == 1
    assert "New USB storage device" in result.findings[0].title
    assert result.unavailable == []
    assert "Amcache contained no application records" in result.notes
    assert conn.execute("SELECT COUNT(*) FROM usb_devices").fetchone()[0] == 1
    assert not copy.exists()


def test_forensics_job_marks_an_unavailable_amcache_as_partial(monkeypatch, tmp_path):
    from hth import db
    from hth.core import jobs

    copy = tmp_path / "copy.hve"
    copy.write_bytes(b"x")
    monkeypatch.setattr(forensics, "usb_entries", lambda: [_usb_entry()])
    monkeypatch.setattr(forensics, "_copy_hive", lambda: (copy, None))

    def unavailable(path):
        raise forensics.AmcacheUnavailable("Amcache parser unavailable (regipy: ImportError)")

    monkeypatch.setattr(forensics, "read_amcache", unavailable)
    with db.session() as session:
        job_id = jobs.create_job(session, "forensics")
    jobs.run_job(job_id)
    with db.session() as session:
        row = jobs.get_job(session, job_id)
        assert row["state"] == "partial"
        assert "Amcache parser unavailable" in row["message"]
        assert session.execute(
            "SELECT COUNT(*) FROM usb_devices WHERE instance_id = ?",
            ("Disk&Ven_X\\1",),
        ).fetchone()[0] == 1
        session.execute("DELETE FROM usb_devices WHERE instance_id = ?", ("Disk&Ven_X\\1",))
        session.execute("DELETE FROM jobs WHERE id = ?", (job_id,))
        session.execute("DELETE FROM findings WHERE module = 'forensics'")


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
