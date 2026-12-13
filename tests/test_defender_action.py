"""Defender signature update and quick scan actions."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import defender_action
from hth.core.models import CollectorContext


def ctx_for(conn, output: str | None = None) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=(lambda script, timeout=None: output),
        run_command=None,
    )


def update_payload(**overrides) -> str:
    payload = {
        "ok": True,
        "version": "1.445.67.0",
        "updated": "2026-12-12T01:00:00+00:00",
    }
    payload.update(overrides)
    return json.dumps(payload)


def scan_payload(count: int = 0) -> str:
    return json.dumps(
        {
            "ok": True,
            "count": count,
            "detections": [
                {"threat_id": "1234", "detected_at": "2026-12-12T01:05:00+00:00"}
            ]
            if count
            else [],
        }
    )


def test_signature_update_success_is_recorded(conn):
    result = defender_action.run(ctx_for(conn, update_payload()), {"action": "update"})
    assert result.items == 1
    assert any("1.445.67.0" in note for note in result.notes)

    state = defender_action.status(conn)
    assert state["ok"] is True
    assert state["signature_version"] == "1.445.67.0"
    assert state["signature_updated"] == "2026-12-12T01:00:00+00:00"
    assert state["last_action"] == "update"


def test_signature_update_failure_is_honest(conn):
    result = defender_action.run(
        ctx_for(conn, update_payload(ok=False, error="Access is denied.")), {"action": "update"}
    )
    assert result.items == 1
    assert any("administrator" in note for note in result.notes)
    state = defender_action.status(conn)
    assert state["ok"] is False
    assert "Access is denied" in state["message"]


def test_quick_scan_with_no_detections(conn):
    result = defender_action.run(ctx_for(conn, scan_payload(0)), {"action": "scan"})
    assert any("no new detections" in note for note in result.notes)
    state = defender_action.status(conn)
    assert state["scan_detections"] == 0
    assert state["last_action"] == "scan"


def test_quick_scan_records_detections(conn):
    result = defender_action.run(ctx_for(conn, scan_payload(2)), {"action": "scan"})
    assert any("2 new detection" in note for note in result.notes)
    state = defender_action.status(conn)
    assert state["scan_detections"] == 2
    assert state["detections"][0]["threat_id"] == "1234"


def test_scan_failure_is_recorded(conn):
    result = defender_action.run(
        ctx_for(conn, json.dumps({"ok": False, "error": "The scan could not start."})),
        {"action": "scan"},
    )
    assert any("failed" in note.lower() for note in result.notes)
    assert defender_action.status(conn)["ok"] is False


def test_an_unreadable_answer_is_unavailable(conn):
    result = defender_action.run(ctx_for(conn, None), {"action": "update"})
    assert result.unavailable
    assert defender_action.status(conn) is None


def test_json_is_extracted_from_powershell_noise(conn):
    noisy = "WARNING: something\r\n" + update_payload()
    result = defender_action.run(ctx_for(conn, noisy), {"action": "update"})
    assert result.items == 1
    assert defender_action.status(conn)["signature_version"] == "1.445.67.0"


def test_an_unknown_action_does_not_crash(conn):
    result = defender_action.run(ctx_for(conn, update_payload()), {"action": "delete-everything"})
    assert result.unavailable
    assert "unknown Defender action" in result.unavailable[0]


def test_the_action_result_survives_a_bad_meta_value(conn):
    conn.execute(
        "INSERT INTO app_meta (key, value) VALUES ('defender_action', 'not json')"
        " ON CONFLICT(key) DO UPDATE SET value = 'not json'"
    )
    assert defender_action.status(conn) is None


def test_both_actions_are_registered_as_jobs():
    from hth.collectors import COLLECTORS

    assert COLLECTORS["defender_action"] is defender_action.run
