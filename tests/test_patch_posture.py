"""Patch posture collector: Windows build, update, reboot and service state."""

from __future__ import annotations

import json

import pytest
from hth import config
from hth.collectors import patch_posture
from hth.core.models import CollectorContext

STATUSES = {"ok", "info", "unavailable"}


def ctx_for(conn, run_powershell=None) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=run_powershell,
    )


def healthy_payload() -> dict:
    return {
        "build": {
            "product": "Windows 10 Pro",
            "display": "26H2",
            "build": "26300",
            "ubr": 10251,
            "edition": "Professional",
            "error": None,
        },
        "hotfix": {
            "count": 5,
            "latest_id": "KB5143579",
            "latest_installed": "2026-12-12T00:00:00.0000000",
            "latest_description": "Security Update",
            "error": None,
        },
        "pending": {"pending": False, "reasons": [], "error": None},
        "wuauserv": {"status": "Running", "start_type": "Automatic", "error": None},
        "pause": {"pause_until": None},
    }


def state_rows(conn) -> dict:
    rows = conn.execute(
        "SELECT check_name, area, status, detail FROM security_state WHERE area = ?",
        (patch_posture.MODULE,),
    ).fetchall()
    return {row["check_name"]: row for row in rows}


def detail_of(row) -> dict:
    return json.loads(row["detail"] or "{}")


def assert_statuses(rows) -> None:
    for row in rows.values():
        assert row["status"] in STATUSES


def run_payload(conn, payload):
    ctx = ctx_for(conn, lambda script: json.dumps(payload))
    result = patch_posture.run(ctx, {})
    assert result.findings == []
    rows = state_rows(conn)
    assert_statuses(rows)
    return result, rows


def test_healthy_payload_records_ok_rows(conn):
    result, rows = run_payload(conn, healthy_payload())
    assert result.unavailable == []
    assert result.items == 4
    assert set(rows) == set(patch_posture.CHECKS)
    for row in rows.values():
        assert row["area"] == patch_posture.MODULE
    assert rows[patch_posture.CHECK_BUILD]["status"] == "ok"
    assert rows[patch_posture.CHECK_UPDATE]["status"] == "ok"
    assert rows[patch_posture.CHECK_REBOOT]["status"] == "ok"
    assert rows[patch_posture.CHECK_SERVICE]["status"] == "ok"
    build = detail_of(rows[patch_posture.CHECK_BUILD])
    assert build["product"] == "Windows 11 Pro"
    assert build["display"] == "26H2"
    assert build["build"] == 26300
    assert build["ubr"] == 10251
    assert build["edition"] == "Professional"
    assert build["error"] is None
    assert build["note"] == "Windows 11 Pro 26H2 (build 26300.10251)"
    update = detail_of(rows[patch_posture.CHECK_UPDATE])
    assert update["id"] == "KB5143579"
    assert update["installed"] == "2026-12-12T00:00:00.0000000"
    assert update["description"] == "Security Update"
    assert update["count"] == 5
    assert update["error"] is None
    assert update["note"] == "KB5143579 (Security Update) installed 12 Dec 2026"
    reboot = detail_of(rows[patch_posture.CHECK_REBOOT])
    assert reboot["pending"] is False
    assert reboot["reasons"] == []
    assert reboot["error"] is None
    assert reboot["note"] == "No pending reboot detected"
    service = detail_of(rows[patch_posture.CHECK_SERVICE])
    assert service["state"] == "Running"
    assert service["start_type"] == "Automatic"
    assert service["pause_until"] is None
    assert service["error"] is None
    assert service["note"] == "Windows Update service Running (Automatic)"
    summary = patch_posture.summary(conn)
    assert summary["checked"] is True
    assert summary["build"]["label"] == "Windows 11 Pro 26H2 (26300.10251)"
    assert summary["update"]["label"] == "KB5143579 (12 Dec 2026)"
    assert summary["reboot"]["label"] == "Clear"
    assert summary["service"]["label"] == "Running (Automatic)"


def test_pending_reboot_marks_info(conn):
    payload = healthy_payload()
    payload["pending"] = {"pending": True, "reasons": ["CBS RebootPending", "Pending file renames"], "error": None}
    result, rows = run_payload(conn, payload)
    assert result.unavailable == []
    assert result.items == 4
    reboot_row = rows[patch_posture.CHECK_REBOOT]
    assert reboot_row["status"] == "info"
    reboot = detail_of(reboot_row)
    assert reboot["pending"] is True
    assert reboot["reasons"] == ["CBS RebootPending", "Pending file renames"]
    assert "Pending reboot (CBS RebootPending, Pending file renames)" in reboot["note"]
    assert rows[patch_posture.CHECK_BUILD]["status"] == "ok"
    assert rows[patch_posture.CHECK_UPDATE]["status"] == "ok"
    assert rows[patch_posture.CHECK_SERVICE]["status"] == "ok"
    summary = patch_posture.summary(conn)
    assert summary["reboot"]["label"] == "Pending (CBS RebootPending, Pending file renames)"


@pytest.mark.parametrize(
    "status,start_type,pause_until,expected_label,expected_note",
    [
        ("Stopped", "Manual", None, "Stopped (Manual)", "Windows Update service Stopped (Manual)"),
        (
            "Stopped",
            "Manual",
            "2026-12-31T00:00:00Z",
            "Stopped (Manual), paused until 31 Dec 2026",
            "Windows Update service Stopped (Manual), updates paused until 31 Dec 2026",
        ),
        ("Stopped", "Disabled", None, "Stopped (Disabled)", "Windows Update service Stopped (Disabled)"),
    ],
)
def test_service_states(conn, status, start_type, pause_until, expected_label, expected_note):
    payload = healthy_payload()
    payload["wuauserv"] = {"status": status, "start_type": start_type, "error": None}
    payload["pause"] = {"pause_until": pause_until}
    result, rows = run_payload(conn, payload)
    assert result.unavailable == []
    assert result.items == 4
    service_row = rows[patch_posture.CHECK_SERVICE]
    assert service_row["status"] == "info"
    service = detail_of(service_row)
    assert service["state"] == status
    assert service["start_type"] == start_type
    assert service["pause_until"] == (pause_until or None)
    assert service["note"] == expected_note
    assert rows[patch_posture.CHECK_BUILD]["status"] == "ok"
    assert rows[patch_posture.CHECK_UPDATE]["status"] == "ok"
    assert rows[patch_posture.CHECK_REBOOT]["status"] == "ok"
    summary = patch_posture.summary(conn)
    assert summary["service"]["label"] == expected_label


def test_no_hotfix_records_reports_info(conn):
    payload = healthy_payload()
    payload["hotfix"] = {"count": 0, "latest_id": None, "latest_installed": None, "latest_description": None, "error": None}
    result, rows = run_payload(conn, payload)
    assert result.unavailable == []
    assert result.items == 4
    update_row = rows[patch_posture.CHECK_UPDATE]
    assert update_row["status"] == "info"
    update = detail_of(update_row)
    assert update["note"] == "No installed updates reported"
    assert update["count"] == 0
    assert update["id"] is None
    assert rows[patch_posture.CHECK_BUILD]["status"] == "ok"
    assert rows[patch_posture.CHECK_REBOOT]["status"] == "ok"
    assert rows[patch_posture.CHECK_SERVICE]["status"] == "ok"
    summary = patch_posture.summary(conn)
    assert summary["update"]["label"] == "None reported"


def test_admin_denied_individual_reads_are_unavailable(conn):
    payload = {
        "build": {"product": None, "display": None, "build": None, "ubr": None, "edition": None, "error": "SecurityException: Access denied"},
        "hotfix": {"count": None, "latest_id": None, "latest_installed": None, "latest_description": None, "error": "CimException: Access denied"},
        "pending": {"pending": None, "reasons": [], "error": "UnauthorizedAccessException: Access denied"},
        "wuauserv": {"status": None, "start_type": None, "error": "Access denied"},
        "pause": {"pause_until": None},
    }
    result, rows = run_payload(conn, payload)
    assert result.unavailable == []
    assert result.items == 4
    for check in patch_posture.CHECKS:
        row = rows[check]
        assert row["status"] == "unavailable"
        assert "needs administrator rights (access denied)" in detail_of(row)["note"]
    summary = patch_posture.summary(conn)
    for item in (summary["build"], summary["update"], summary["reboot"], summary["service"]):
        assert item["label"] == "Unavailable"


@pytest.mark.parametrize("probe", [lambda script: None, lambda script: "not json", None])
def test_probe_failure_marks_all_unavailable(conn, probe):
    result = patch_posture.run(ctx_for(conn, probe), {})
    assert result.findings == []
    assert any("Patch posture" in item for item in result.unavailable)
    assert result.items == 4
    rows = state_rows(conn)
    assert set(rows) == set(patch_posture.CHECKS)
    for row in rows.values():
        assert row["status"] == "unavailable"
        assert "PowerShell probe unavailable" in detail_of(row)["note"]
    summary = patch_posture.summary(conn)
    assert summary["checked"] is True
    for item in (summary["build"], summary["update"], summary["reboot"], summary["service"]):
        assert item["label"] == "Unavailable"


def test_empty_database_summary_is_not_checked(conn):
    summary = patch_posture.summary(conn)
    assert summary["checked"] is False
    assert summary["checked_at"] is None
    for item in (summary["build"], summary["update"], summary["reboot"], summary["service"]):
        assert item["label"] == "Not checked"
        assert item["status"] == ""


def test_registration():
    from hth import collectors

    assert "patch_posture" in collectors.COLLECTORS
    assert "patch_posture" in collectors.AUDIT_SEQUENCE
    assert collectors.COLLECTOR_LABELS["patch_posture"]
    assert patch_posture.MODULE == "patch_posture"
    assert set(patch_posture.CHECKS) == {"windows_build", "latest_update", "pending_reboot", "windows_update_service"}
