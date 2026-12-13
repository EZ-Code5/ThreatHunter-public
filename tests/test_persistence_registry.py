"""End-to-end registry round trip for a harmless HKCU Run entry.

Opt in with::

    $env:HTH_ALLOW_REGISTRY_TESTS = "1"
    .venv\\Scripts\\python.exe -m pytest tests/test_persistence_registry.py

This creates and then removes a Run value named ``HomeThreatHunterTestEntry``
pointing at notepad.exe. It is the acceptance test from the PRD: a new entry is
detected, can be disabled, and can be restored exactly as it was.
"""

from __future__ import annotations

import os
import winreg

import pytest
from hth import config
from hth.collectors import persistence
from hth.core import actions
from hth.core.models import CollectorContext
from hth.core.winapi import registry
from hth.core.winapi.runner import run_command, run_powershell

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("HTH_ALLOW_REGISTRY_TESTS") != "1",
        reason="set HTH_ALLOW_REGISTRY_TESTS=1 to modify (and restore) one HKCU Run value",
    ),
]

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
TEST_NAME = "HomeThreatHunterTestEntry"


@pytest.fixture()
def test_run_value():
    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_WRITE
    ) as key:
        winreg.SetValueEx(key, TEST_NAME, 0, winreg.REG_SZ, "notepad.exe")
    try:
        yield TEST_NAME
    finally:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_READ | winreg.KEY_WRITE
            ) as key:
                winreg.DeleteValue(key, TEST_NAME)
        except OSError:
            pass


def make_context(conn) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings=config.all_settings(conn),
        is_elevated=False,
        run_powershell=run_powershell,
        run_command=run_command,
    )


def test_disable_then_restore_round_trip(conn, test_run_value):
    ctx = make_context(conn)

    # 1. Baseline without the test value.
    registry.delete_value("HKCU", RUN_KEY, TEST_NAME)
    persistence.run(ctx, {})
    registry.write_value("HKCU", RUN_KEY, TEST_NAME, "notepad.exe", winreg.REG_SZ)

    # 2. Scan again: the entry must be detected as new.
    result = persistence.run(ctx, {})
    row = conn.execute(
        "SELECT * FROM persistence_entries WHERE name = ? AND location = 'run'", (TEST_NAME,)
    ).fetchone()
    assert row is not None, "the test Run value was not enumerated"
    assert any(
        "New auto-start entry" in finding.title and TEST_NAME in finding.title
        for finding in result.findings
    ), "a new Run value must raise exactly one new-entry finding"

    # 3. Disable: the value disappears from Run and a backup is recorded.
    action_id = persistence.disable_entry(ctx, row["id"])
    assert registry.read_value("HKCU", RUN_KEY, TEST_NAME) is None
    action = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    assert action["kind"] == "disable_registry_value"

    # 4. Restore: the value comes back byte-for-byte.
    actions.undo_action(conn, action_id)
    restored = registry.read_value("HKCU", RUN_KEY, TEST_NAME)
    assert restored is not None
    assert restored.value == "notepad.exe"
    assert restored.type_code == winreg.REG_SZ

    undone = conn.execute("SELECT undone_at FROM actions WHERE id = ?", (action_id,)).fetchone()
    assert undone["undone_at"] is not None
