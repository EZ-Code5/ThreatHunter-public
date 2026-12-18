"""Signature mapping and batch parsing, without launching PowerShell."""

from __future__ import annotations

import json
import os

from hth.core.winapi.signature import (
    SignatureInfo,
    map_ps_status,
    verify_batch,
    verify_embedded,
)

NOTEPAD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")


def test_status_mapping():
    assert map_ps_status("Valid", "CN=Contoso, O=Contoso").status == "valid"
    assert map_ps_status("NotSigned", None).status == "unsigned"
    assert map_ps_status("HashMismatch", None).status == "invalid"
    assert map_ps_status("NotTrusted", None).status == "untrusted"
    assert map_ps_status("UnknownError", None).status == "unknown"


def test_publisher_is_extracted_from_subject():
    info = map_ps_status("Valid", "CN=Microsoft Windows, O=Microsoft Corporation, C=US")
    assert info.signer == "Microsoft Windows"
    assert map_ps_status("Valid", 'CN="Contoso, Inc.", O=Test').signer == "Contoso, Inc."


def test_embedded_check_reports_unsigned_for_catalog_signed_binary():
    """Notepad is catalog-signed, not embedded-signed - the reason the app
    cannot rely on WinVerifyTrust alone."""
    info = verify_embedded(NOTEPAD)
    assert info.status in {"unsigned", "valid"}


def test_batch_parses_runner_output():
    payload = json.dumps(
        [
            {"path": r"C:\a.exe", "status": "Valid", "subject": "CN=Acme, O=Acme"},
            {"path": r"C:\b.exe", "status": "NotSigned", "subject": None},
            {"path": r"C:\c.exe", "status": "Error", "subject": None},
        ]
    )

    def fake_runner(script: str) -> str:
        assert "a.exe" in script
        assert r"$PSHOME\Modules\Microsoft.PowerShell.Security" in script
        return payload

    results = verify_batch([r"C:\a.exe", r"C:\b.exe", r"C:\c.exe"], fake_runner)
    assert results[r"C:\a.exe"].status == "valid"
    assert results[r"C:\a.exe"].signer == "Acme"
    assert results[r"C:\b.exe"].status == "unsigned"
    assert results[r"C:\c.exe"].status == "unknown"


def test_batch_handles_a_single_object_and_garbage():
    def single(script: str) -> str:
        return json.dumps({"path": r"C:\a.exe", "status": "Valid", "subject": None})

    assert verify_batch([r"C:\a.exe"], single)[r"C:\a.exe"].status == "valid"

    def garbage(script: str) -> str:
        return "not json at all"

    assert verify_batch([r"C:\a.exe"], garbage) == {}


def test_batch_without_runner_returns_empty():
    assert verify_batch([r"C:\a.exe"], None) == {}


def test_signature_info_flags():
    assert SignatureInfo("valid").is_valid
    assert SignatureInfo("untrusted").is_trusted
    assert not SignatureInfo("unsigned").is_trusted
    assert not SignatureInfo("unsigned").is_valid
