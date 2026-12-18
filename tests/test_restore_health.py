"""System Restore, VSS and shadow-copy health collector."""

from __future__ import annotations

import json

import pytest
from hth import config
from hth.collectors import restore_health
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
        "system_restore": {
            "enabled": True,
            "disable_sr": None,
            "policy_disable_sr": None,
            "error": None,
        },
        "vss": {"status": "Running", "start_type": "Manual", "error": None},
        "shadow_storage": {"used": 1073741824, "max": 4294967296, "count": 1, "error": None},
        "restore_point": {
            "sequence": 5,
            "created_at": "2026-01-01T00:00:00+00:00",
            "description": "System Restore",
            "error": None,
        },
    }


def state_rows(conn) -> dict:
    rows = conn.execute(
        "SELECT check_name, area, status, detail FROM security_state WHERE area = ?",
        (restore_health.MODULE,),
    ).fetchall()
    return {row["check_name"]: row for row in rows}


def detail_of(row) -> dict:
    return json.loads(row["detail"] or "{}")


def test_healthy_payload_records_ok_rows(conn):
    result = restore_health.run(ctx_for(conn, lambda script: json.dumps(healthy_payload())), {})
    assert result.findings == []
    assert result.unavailable == []
    assert result.items == 4
    rows = state_rows(conn)
    assert set(rows) == set(restore_health.CHECKS)
    for row in rows.values():
        assert row["area"] == restore_health.MODULE
        assert row["status"] in STATUSES
    assert rows[restore_health.CHECK_ENABLED]["status"] == "ok"
    assert rows[restore_health.CHECK_VSS]["status"] == "ok"
    assert rows[restore_health.CHECK_STORAGE]["status"] == "ok"
    assert rows[restore_health.CHECK_POINT]["status"] == "ok"
    storage = detail_of(rows[restore_health.CHECK_STORAGE])
    assert storage["used"] == 1073741824
    assert storage["max"] == 4294967296
    assert storage["count"] == 1
    point = detail_of(rows[restore_health.CHECK_POINT])
    assert point["sequence"] == 5
    assert point["description"] == "System Restore"
    vss = detail_of(rows[restore_health.CHECK_VSS])
    assert vss["state"] == "Running"
    assert vss["start_type"] == "Manual"
    assert "Running (Manual)" in vss["note"]
    assert "1.0 GiB used of 4.0 GiB" in storage["note"]
    assert "Latest restore point" in point["note"]
    summary = restore_health.summary(conn)
    assert summary["checked"] is True
    assert summary["enabled"]["label"] == "Enabled"
    assert summary["vss"]["label"] == "Running (Manual)"
    assert summary["storage"]["label"] == "1.0 GiB / 4.0 GiB"
    assert summary["point"]["label"]
    assert summary["point"]["label"] != "Unavailable"


def test_disabled_and_no_storage_and_no_points(conn):
    payload = {
        "system_restore": {
            "enabled": False,
            "disable_sr": None,
            "policy_disable_sr": None,
            "error": None,
        },
        "vss": {"status": "Running", "start_type": "Manual", "error": None},
        "shadow_storage": {"used": 0, "max": 0, "count": 0, "error": None},
        "restore_point": {"sequence": None, "created_at": None, "description": None, "error": None},
    }
    result = restore_health.run(ctx_for(conn, lambda script: json.dumps(payload)), {})
    assert result.findings == []
    assert result.unavailable == []
    rows = state_rows(conn)
    assert rows[restore_health.CHECK_ENABLED]["status"] == "info"
    assert "disabled" in detail_of(rows[restore_health.CHECK_ENABLED])["note"]
    assert rows[restore_health.CHECK_STORAGE]["status"] == "info"
    assert "No shadow storage configured" in detail_of(rows[restore_health.CHECK_STORAGE])["note"]
    assert rows[restore_health.CHECK_POINT]["status"] == "info"
    assert "No restore point recorded" in detail_of(rows[restore_health.CHECK_POINT])["note"]
    storage = detail_of(rows[restore_health.CHECK_STORAGE])
    assert storage["used"] == 0
    assert storage["max"] == 0
    assert storage["count"] == 0
    summary = restore_health.summary(conn)
    assert summary["enabled"]["label"] == "Disabled"
    assert summary["storage"]["label"] == "None configured"
    assert summary["point"]["label"] == "None recorded"
    assert summary["vss"]["label"] == "Running (Manual)"


def test_admin_only_reads_are_unavailable(conn):
    payload = {
        "system_restore": {
            "enabled": True,
            "disable_sr": None,
            "policy_disable_sr": None,
            "error": None,
        },
        "vss": {"status": "Running", "start_type": "Manual", "error": None},
        "shadow_storage": {
            "used": None,
            "max": None,
            "count": None,
            "error": "CimException: Access denied",
        },
        "restore_point": {
            "sequence": None,
            "created_at": None,
            "description": None,
            "error": "ManagementException: Access denied",
        },
    }
    result = restore_health.run(ctx_for(conn, lambda script: json.dumps(payload)), {})
    assert result.findings == []
    assert result.unavailable == []
    rows = state_rows(conn)
    assert rows[restore_health.CHECK_ENABLED]["status"] == "ok"
    assert rows[restore_health.CHECK_VSS]["status"] == "ok"
    storage_row = rows[restore_health.CHECK_STORAGE]
    assert storage_row["status"] == "unavailable"
    assert "needs administrator rights" in detail_of(storage_row)["note"]
    point_row = rows[restore_health.CHECK_POINT]
    assert point_row["status"] == "unavailable"
    assert "needs administrator rights" in detail_of(point_row)["note"]
    summary = restore_health.summary(conn)
    assert summary["enabled"]["label"] == "Enabled"
    assert summary["vss"]["label"] == "Running (Manual)"
    assert summary["storage"]["label"] == "Unavailable"
    assert summary["point"]["label"] == "Unavailable"


@pytest.mark.parametrize(
    "probe",
    [lambda script: None, lambda script: "not json", None],
)
def test_probe_failure_marks_all_unavailable(conn, probe):
    result = restore_health.run(ctx_for(conn, probe), {})
    assert result.findings == []
    assert any("System restore health" in item for item in result.unavailable)
    assert result.items == 4
    rows = state_rows(conn)
    assert set(rows) == set(restore_health.CHECKS)
    for row in rows.values():
        assert row["status"] == "unavailable"
        assert "PowerShell probe unavailable" in detail_of(row)["note"]
    summary = restore_health.summary(conn)
    assert summary["checked"] is True
    for item in (summary["enabled"], summary["vss"], summary["storage"], summary["point"]):
        assert item["label"] == "Unavailable"


def test_initialization_failure_maps_to_friendly_note(conn):
    payload = healthy_payload()
    payload["shadow_storage"] = {
        "used": None,
        "max": None,
        "count": None,
        "error": "CimException: Initialization failure",
    }
    result = restore_health.run(ctx_for(conn, lambda script: json.dumps(payload)), {})
    assert result.findings == []
    assert result.unavailable == []
    rows = state_rows(conn)
    storage_row = rows[restore_health.CHECK_STORAGE]
    assert storage_row["status"] == "unavailable"
    note = detail_of(storage_row)["note"]
    assert "query failed" in note
    assert "Initialization failure" not in note
    assert rows[restore_health.CHECK_ENABLED]["status"] == "ok"
    assert rows[restore_health.CHECK_VSS]["status"] == "ok"
    assert rows[restore_health.CHECK_POINT]["status"] == "ok"


def test_empty_database_summary_is_not_checked(conn):
    summary = restore_health.summary(conn)
    assert summary["checked"] is False
    assert summary["checked_at"] is None
    for item in (summary["enabled"], summary["vss"], summary["storage"], summary["point"]):
        assert item["label"] == "Not checked"
        assert item["status"] == ""


def test_registration():
    from hth import collectors

    assert "restore_health" in collectors.COLLECTORS
    assert "restore_health" in collectors.AUDIT_SEQUENCE
    assert collectors.COLLECTOR_LABELS["restore_health"]
    assert restore_health.MODULE == "restore_health"
    assert set(restore_health.CHECKS) == {
        "system_restore_enabled",
        "vss_service",
        "shadow_storage",
        "latest_restore_point",
    }
