"""Unit tests for the Print Monitor and LSA package persistence surfaces."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from hth.collectors.persistence import autoruns, rules
from hth.collectors.persistence.models import (
    LOC_LSAPKG,
    LOC_NATIVE,
    LOC_PRINTMON,
    PersistenceEntry,
)


def value(data):
    return SimpleNamespace(name="Driver", value=data)


def test_print_monitors_are_enumerated(monkeypatch):
    monkeypatch.setattr(autoruns.registry, "subkey_names", lambda hive, path: ["Appmon", "Evil"])
    monkeypatch.setattr(
        autoruns.registry,
        "read_values",
        lambda hive, path: [value("Appmon.dll")] if path.endswith("Appmon") else [],
    )
    monkeypatch.setattr(autoruns.registry, "read_value", lambda hive, path, name: None)
    monkeypatch.setattr(autoruns, "_system_dll", lambda name: None)

    entries = autoruns._print_monitors()
    assert [entry.name for entry in entries] == ["Appmon", "Evil"]
    assert all(entry.location == LOC_PRINTMON for entry in entries)
    assert entries[0].command == "Appmon.dll"
    assert entries[0].key_path == r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Appmon"


def test_lsa_packages_are_enumerated(monkeypatch):
    values = {
        ("HKLM", autoruns._LSA, "Authentication Packages"): value(["msv1_0"]),
        ("HKLM", autoruns._LSA, "Notification Packages"): value(["scecli", "evil"]),
        ("HKLM", autoruns._LSA, "Security Packages"): value([""]),
    }

    def read_value(hive, path, name):
        return values.get((hive, path, name))

    monkeypatch.setattr(autoruns.registry, "read_value", read_value)
    monkeypatch.setattr(autoruns, "_system_dll", lambda name: None)

    entries = autoruns._lsa_packages()
    assert [entry.name for entry in entries] == [
        "Authentication Packages: msv1_0",
        "Notification Packages: scecli",
        "Notification Packages: evil",
    ]
    assert all(entry.location == LOC_LSAPKG for entry in entries)
    assert entries[-1].raw["package"] == "evil"


def test_native_messaging_host_manifest_is_resolved(tmp_path, monkeypatch):
    exe = tmp_path / "host.exe"
    exe.write_bytes(b"MZ")
    manifest = tmp_path / "host.json"
    manifest.write_text(json.dumps({"name": "com.example.host", "path": str(exe)}), encoding="utf-8")

    monkeypatch.setattr(
        autoruns.registry,
        "subkey_names",
        lambda hive, path: ["com.example.host"]
        if hive == "HKCU" and "Chrome\\NativeMessagingHosts" in path
        else [],
    )
    monkeypatch.setattr(
        autoruns.registry,
        "read_value",
        lambda hive, path, name: value(str(manifest)),
    )
    entries = autoruns._native_messaging_hosts()
    assert len(entries) == 1
    assert entries[0].location == LOC_NATIVE
    assert entries[0].name == "com.example.host"
    assert entries[0].resolved_path == str(exe)
    assert entries[0].raw["browser"] == "Chrome"


def test_new_native_host_is_medium():
    entry = PersistenceEntry(
        location=LOC_NATIVE,
        name="com.example.host",
        command="C:\\Tools\\host.exe",
    )
    findings = rules.evaluate(entry, is_new=True)
    assert findings
    assert findings[0].severity == "medium"


def test_new_lsa_package_is_medium_not_low():
    entry = PersistenceEntry(
        location=LOC_LSAPKG,
        name="Notification Packages: evil",
        command="evil.dll",
    )
    findings = rules.evaluate(entry, is_new=True)
    assert findings
    assert findings[0].severity == "medium"


def test_system_dll_prefers_a_real_file(tmp_path, monkeypatch):
    target = tmp_path / "example.dll"
    target.write_bytes(b"MZ")
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    (tmp_path / "System32").mkdir()
    (tmp_path / "System32" / "example.dll").write_bytes(b"MZ")
    assert autoruns._system_dll("example.dll") == str(tmp_path / "System32" / "example.dll")
    assert autoruns._system_dll(str(target)) == str(target)
    assert autoruns._system_dll("missing.dll") is None


def test_new_persistence_source_is_recorded_silently(conn):
    from hth.collectors.persistence import store

    first = PersistenceEntry(
        location=LOC_PRINTMON,
        name="Appmon",
        command="C:\\Windows\\System32\\AppMon.dll",
        key_path=r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Appmon",
    )
    count, findings = store.sync(conn, [first])
    assert count == 1
    assert findings == []

    second = PersistenceEntry(
        location=LOC_PRINTMON,
        name="Evil Monitor",
        command="C:\\Temp\\evil.dll",
        key_path=r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Evil",
    )
    _, findings = store.sync(conn, [first, second])
    assert any("Evil Monitor" in finding.title for finding in findings)


@pytest.mark.parametrize("name", ["", "   "])
def test_empty_dll_names_are_ignored(name):
    assert autoruns._system_dll(name) is None
