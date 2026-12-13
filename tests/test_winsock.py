"""Winsock/LSP catalog detection and clean auto-resolution."""

from __future__ import annotations

from hth import config
from hth.collectors import winsock
from hth.collectors.common import state_finding
from hth.core.findings import ingest
from hth.core.models import CollectorContext
from hth.core.winapi.signature import SignatureInfo


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(conn=conn, paths=config.PATHS, settings={})


def entry(path: str, name: str = "Test provider") -> dict[str, str]:
    return {
        "catalog": "Protocol_Catalog9",
        "architecture": "Catalog_Entries64",
        "entry": "000000000001",
        "name": name,
        "path": path,
    }


def test_outside_provider_is_medium(monkeypatch, conn, tmp_path):
    dll = tmp_path / "evil.dll"
    dll.write_bytes(b"MZ")
    monkeypatch.setattr(winsock, "catalog_entries", lambda: [entry(str(dll))])
    monkeypatch.setattr(
        winsock,
        "resolve_signatures",
        lambda *args, **kwargs: {str(dll): SignatureInfo("valid", "CN=Acme")},
    )
    result = winsock.run(ctx_for(conn))
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity == "medium"
    assert finding.guidance_key == "winsock_provider"
    assert finding.evidence["providers"][0]["reason"].startswith("provider DLL is outside")


def test_third_party_inside_windows_is_low(monkeypatch, conn, tmp_path):
    root = tmp_path / "Windows"
    dll = root / "System32" / "vendor.dll"
    dll.parent.mkdir(parents=True)
    dll.write_bytes(b"MZ")
    monkeypatch.setattr(winsock, "_system_root", lambda: str(root))
    monkeypatch.setattr(winsock, "catalog_entries", lambda: [entry(str(dll))])
    monkeypatch.setattr(
        winsock,
        "resolve_signatures",
        lambda *args, **kwargs: {str(dll): SignatureInfo("valid", "CN=Vendor")},
    )
    result = winsock.run(ctx_for(conn))
    assert result.findings[0].severity == "low"


def test_clean_microsoft_provider_resolves_the_state_finding(monkeypatch, conn, tmp_path):
    root = tmp_path / "Windows"
    dll = root / "System32" / "mswsock.dll"
    dll.parent.mkdir(parents=True)
    dll.write_bytes(b"MZ")
    monkeypatch.setattr(winsock, "_system_root", lambda: str(root))
    monkeypatch.setattr(winsock, "catalog_entries", lambda: [entry(str(dll))])
    monkeypatch.setattr(
        winsock,
        "resolve_signatures",
        lambda *args, **kwargs: {
            str(dll): SignatureInfo("valid", "CN=Microsoft Windows, O=Microsoft Corporation")
        },
    )
    ingest(
        conn,
        [
            state_finding(
                "winsock_provider",
                "winsock",
                "Winsock catalog has 1 provider(s) worth reviewing",
                "description",
                "medium",
                {"count": 1},
            )
        ],
    )
    result = winsock.run(ctx_for(conn))
    assert result.findings == []
    row = conn.execute(
        "SELECT status, auto_resolved FROM findings WHERE entity_ref = 'winsock_provider'"
    ).fetchone()
    assert (row["status"], row["auto_resolved"]) == ("resolved", 1)
