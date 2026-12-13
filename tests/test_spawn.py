"""Worker spawning must never show a console window."""

from __future__ import annotations

import subprocess
import sys

import pytest
from hth.core.winapi import runner


def test_pythonw_is_preferred():
    interpreter = runner._pythonw()
    if interpreter.lower().endswith("pythonw.exe"):
        assert "pythonw.exe" in interpreter.lower()
    else:
        pytest.skip("pythonw.exe not present next to the interpreter")


def test_detached_spawn_swaps_the_interpreter_and_flags(monkeypatch):
    captured: dict[str, object] = {}

    class FakeProcess:
        pid = 4242

    def fake_popen(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    pid = runner.spawn_detached([sys.executable, "-m", "hth.cli", "worker", "--job", "7"])

    assert pid == 4242
    argv = captured["argv"]
    assert isinstance(argv, list)
    assert argv[0].lower().endswith(("pythonw.exe", "python.exe"))
    assert argv[1:] == ["-m", "hth.cli", "worker", "--job", "7"]

    flags = captured["kwargs"]["creationflags"]
    assert flags & subprocess.DETACHED_PROCESS
    assert flags & subprocess.CREATE_NO_WINDOW


def test_elevated_spawn_uses_a_hidden_window(monkeypatch):
    import win32con

    captured: dict[str, object] = {}

    def fake_shell_execute(hwnd, operation, filename, params, directory, show):
        captured.update(operation=operation, filename=filename, show=show)
        return 0

    monkeypatch.setattr("win32api.ShellExecute", fake_shell_execute)
    runner.spawn_detached([sys.executable, "-m", "hth.cli", "worker", "--job", "9"], elevated=True)

    assert captured["operation"] == "runas"
    assert str(captured["filename"]).lower().endswith(("pythonw.exe", "python.exe"))
    assert captured["show"] == win32con.SW_HIDE
