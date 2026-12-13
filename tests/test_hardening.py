"""Reversible hardening: previews, backup, apply, restore and the routes."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from hth import config, db
from hth.app import create_app
from hth.core import hardening
from hth.core.models import CollectorContext
from hth.core.winapi import registry
from hth.security.session import SecurityContext

TOKEN = "hardening-token-0123456789abcdef01"
PORT = 8765
CSRF = SecurityContext(token=TOKEN, port=PORT).csrf_token


class Store(dict):
    def write(self, hive: str, path: str, name: str, value: int, type_code: int) -> bool:
        self[name] = registry.RegValue(name, value, type_code)
        return True

    def delete(self, hive: str, path: str, name: str) -> bool:
        self.pop(name, None)
        return True


def ctx_for(conn, *, elevated: bool = True, powershell=None) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        is_elevated=elevated,
        run_powershell=powershell,
        run_command=None,
    )


@pytest.fixture()
def forged(monkeypatch):
    store = Store()
    monkeypatch.setattr(hardening.registry, "read_value", lambda h, p, n: store.get(n))
    monkeypatch.setattr(hardening.registry, "write_value", store.write)
    monkeypatch.setattr(hardening.registry, "delete_value", store.delete)
    return store


# --------------------------------------------------------------------------
# Definitions and state
# --------------------------------------------------------------------------


def test_every_action_shows_the_exact_change():
    assert 'EnableMulticast /t REG_DWORD /d 0' in hardening.ACTIONS["llmnr"].preview[0]
    assert "NoDriveTypeAutoRun /t REG_DWORD /d 255" in hardening.ACTIONS["autorun"].preview[0]
    assert any("auditpol" in line for line in hardening.ACTIONS["audit_4688"].preview)
    assert any("ProcessCreationIncludeCmdLine_Enabled" in line for line in hardening.ACTIONS["audit_4688"].preview)
    assert any("EnableScriptBlockLogging" in line for line in hardening.ACTIONS["ps_logging"].preview)
    assert any("EnableSmartScreen" in line for line in hardening.ACTIONS["smartscreen"].preview)
    assert any("RequireSecuritySignature" in line for line in hardening.ACTIONS["smb_signing"].preview)


def test_read_state_before_and_after(conn, forged):
    state = hardening.read_state(conn, "llmnr")
    assert state["applied"] is False
    assert "not set" in state["current"]

    forged["EnableMulticast"] = registry.RegValue("EnableMulticast", 0, hardening.REG_DWORD)
    state = hardening.read_state(conn, "llmnr")
    assert state["applied"] is True
    assert state["current"] == "disabled"


def test_cards_include_undo_metadata(conn, forged):
    forged["EnableMulticast"] = registry.RegValue("EnableMulticast", 0, hardening.REG_DWORD)
    conn.execute(
        "INSERT INTO actions (ts, kind, target, detail, undo, elevated)"
        " VALUES ('now', 'hardening', 'llmnr', '{}', '{}', 1)"
    )
    card = next(item for item in hardening.cards(conn) if item["key"] == "llmnr")
    assert card["applied"] is True
    assert card["last_action"] is not None


# --------------------------------------------------------------------------
# Apply / restore
# --------------------------------------------------------------------------


def test_apply_writes_a_backup_then_the_value(conn, forged):
    action_id, path = hardening.apply(ctx_for(conn), "llmnr")
    assert path.is_file()
    backup = json.loads(path.read_text(encoding="utf-8"))
    assert backup["registry"][0]["exists"] is False
    assert forged["EnableMulticast"].value == 0

    row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    assert row["kind"] == "hardening"
    undo = json.loads(row["undo"])
    assert undo["operation"] == "hardening_restore"
    assert undo["backup"] == str(path)


def test_restore_removes_a_value_that_did_not_exist(conn, forged):
    action_id, path = hardening.apply(ctx_for(conn), "llmnr")
    assert "EnableMulticast" in forged
    hardening.restore(ctx_for(conn), backup=str(path), action_id=action_id)
    assert "EnableMulticast" not in forged
    assert conn.execute("SELECT undone_at FROM actions WHERE id = ?", (action_id,)).fetchone()[0]


def test_restore_puts_the_previous_value_back(conn, forged):
    forged["NoDriveTypeAutoRun"] = registry.RegValue(
        "NoDriveTypeAutoRun", 145, hardening.REG_DWORD
    )
    action_id, path = hardening.apply(ctx_for(conn), "autorun")
    assert forged["NoDriveTypeAutoRun"].value == 255
    hardening.restore(ctx_for(conn), backup=str(path), action_id=action_id)
    assert forged["NoDriveTypeAutoRun"].value == 145


def test_apply_refuses_without_elevation(conn, forged):
    with pytest.raises(PermissionError):
        hardening.apply(ctx_for(conn, elevated=False), "llmnr")


def test_multi_value_action_round_trips(conn, forged):
    assert len(hardening.ACTIONS) >= 9
    assert len(hardening.ACTIONS["smb_signing"].registry) == 2
    action_id, path = hardening.apply(ctx_for(conn), "smb_signing")
    assert forged["RequireSecuritySignature"].value == 1
    hardening.restore(ctx_for(conn), backup=str(path), action_id=action_id)
    assert forged == {}


def test_audit_policy_round_trips(conn, forged, monkeypatch):
    bits = {"value": 0}

    def powershell(script: str) -> str:
        if "/get" in script:
            return (
                "HTH_OK\nMachine,Policy,Subcategory,GUID,Inclusion,Exclusion,Setting Value\n"
                f"PC,System,Process Creation,x,,,{bits['value']}\n"
            )
        if "/set" in script:
            if "/success:enable" in script:
                bits["value"] |= 1
            if "/failure:enable" in script:
                bits["value"] |= 2
            if "/success:disable" in script:
                bits["value"] &= ~1
            if "/failure:disable" in script:
                bits["value"] &= ~2
            return "HTH_OK"
        return "HTH_FAIL"

    action_id, path = hardening.apply(
        ctx_for(conn, powershell=powershell), "audit_4688"
    )
    assert bits["value"] == 1
    assert forged["ProcessCreationIncludeCmdLine_Enabled"].value == 1

    hardening.restore(
        ctx_for(conn, powershell=powershell), backup=str(path), action_id=action_id
    )
    assert bits["value"] == 0


def test_an_unreadable_audit_policy_aborts_before_changing_anything(conn, forged):
    ctx = ctx_for(conn, powershell=lambda script: "HTH_FAIL")
    with pytest.raises(RuntimeError):
        hardening.apply(ctx, "audit_4688")
    assert "ProcessCreationIncludeCmdLine_Enabled" not in forged
    assert conn.execute("SELECT COUNT(*) FROM actions WHERE kind = 'hardening'").fetchone()[0] == 0


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------


@pytest.fixture()
def authed():
    with db.session() as conn:
        conn.execute("DELETE FROM actions")
    app = create_app(port=PORT, token=TOKEN)
    with TestClient(app, base_url=f"http://127.0.0.1:{PORT}", follow_redirects=False) as client:
        assert client.get(f"/auth?t={TOKEN}").status_code == 303
        yield client


def test_hardening_page_shows_the_commands(authed):
    body = authed.get("/hardening").text
    assert "Reversible hardening" in body
    assert "EnableMulticast" in body
    assert "NoDriveTypeAutoRun" in body
    assert "auditpol" in body
    assert 'hx-post="/hardening/apply"' in body


def test_confirmation_is_required(authed, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params, kwargs)),
    )
    response = authed.post(
        "/hardening/apply",
        data={"action": "llmnr"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert "error=" in response.headers["hx-redirect"]
    assert calls == []


def test_apply_queues_an_elevated_job(authed, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params, kwargs)),
    )
    response = authed.post(
        "/hardening/apply",
        data={"action": "llmnr", "confirm": "1"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert calls == [("hardening", {"action": "llmnr"}, {"elevated": True})]


def test_undo_queues_an_elevated_restore(authed, monkeypatch):
    with db.session() as conn:
        conn.execute(
            "INSERT INTO actions (ts, kind, target, detail, undo, elevated)"
            " VALUES ('now', 'hardening', 'llmnr', '{}', ?, 1)",
            (
                json.dumps(
                    {
                        "operation": "hardening_restore",
                        "action": "llmnr",
                        "backup": "C:\\backup.json",
                    }
                ),
            ),
        )
        action_id = conn.execute("SELECT MAX(id) FROM actions").fetchone()[0]
    calls = []
    monkeypatch.setattr(
        "hth.web.routes.jobs.queue_and_spawn",
        lambda kind, params=None, **kwargs: calls.append((kind, params, kwargs)),
    )
    response = authed.post(
        f"/actions/{action_id}/undo",
        data={"next": "/hardening"},
        headers={"x-hth-csrf": CSRF},
    )
    assert response.status_code == 204
    assert calls and calls[0][0] == "hardening"
    assert calls[0][1]["undo"] is True
    assert calls[0][2] == {"elevated": True}
    assert response.headers["hx-redirect"].startswith("/hardening")
