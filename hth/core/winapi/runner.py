"""Subprocess helpers: run PowerShell and native commands safely.

Why not the ``wmi`` package: it is unmaintained and slow. Where a native
command is simple (``schtasks``, ``bcdedit``) we call it directly; where CIM is
needed we call PowerShell with an encoded command to avoid quoting problems.

Notes
-----
* ``-EncodedCommand`` takes base64 of UTF-16LE. It is not an execution-policy
  bypass; it only avoids shell quoting.
* Every helper returns ``None`` on failure instead of raising, so a collector
  can report "unavailable" and the rest of the app keeps working.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

CREATE_NO_WINDOW = 0x08000000

_PS_PRELUDE = (
    "$ErrorActionPreference = 'Stop';"
    "$ProgressPreference = 'SilentlyContinue';"
    "try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {};"
)

__all__ = [
    "CREATE_NO_WINDOW",
    "decode_output",
    "is_elevated",
    "run_command",
    "run_powershell",
    "run_powershell_json",
    "encode_ps",
]


def encode_ps(script: str) -> str:
    """Encode a PowerShell script for ``-EncodedCommand``."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def decode_output(raw: bytes) -> str:
    """Decode subprocess output that may be UTF-8, UTF-16 or OEM."""
    for encoding in ("utf-8-sig", "utf-16-le"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text.startswith("\ufeff"):
            text = text[1:]
        if text and text.count("\x00") == 0:
            return text
    return raw.decode("utf-8", errors="replace")


def run_command(args: list[str], timeout: float = 60.0) -> str | None:
    """Run a native command, returning stdout text or ``None`` on failure."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0 and not completed.stdout:
        return None
    return decode_output(completed.stdout)


def run_powershell(script: str, timeout: float = 90.0) -> str | None:
    """Run a PowerShell snippet and return its stdout, or ``None``."""
    if os.name != "nt":
        return None
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encode_ps(_PS_PRELUDE + script),
    ]
    return run_command(command, timeout=timeout)


def run_powershell_json(script: str, timeout: float = 90.0) -> Any | None:
    """Run a PowerShell snippet expected to emit JSON; parse it defensively."""
    text = run_powershell(script, timeout=timeout)
    if not text or not text.strip():
        return None
    text = text.strip()
    # Preserve the outermost object or array when PowerShell prepends a warning.
    if not text.startswith(("{", "[")):
        start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=0)
        text = text[start:]
    try:
        return json.loads(text)
    except ValueError:
        return None


def is_elevated() -> bool:
    """True when the current process has an elevated administrator token."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # pragma: no cover - defensive
        return False


def _pythonw() -> str:
    """Path to pythonw.exe, so spawned workers never own a console window."""
    executable = Path(sys.executable)
    windowless = executable.with_name("pythonw.exe")
    return str(windowless) if windowless.exists() else str(executable)


def spawn_detached(args: list[str], *, cwd: str | None = None, elevated: bool = False) -> int:
    """Start a worker process and return its PID.

    The interpreter is swapped for ``pythonw.exe`` and the child is created with
    ``DETACHED_PROCESS | CREATE_NO_WINDOW``: a scan must never flash a console
    window, and an elevated scan must not leave an empty black one behind (its
    results are written to the database, not to stdout).

    ``elevated=True`` triggers a single UAC prompt, and the window is hidden.
    """
    argv = [_pythonw(), *args[1:]]

    if elevated and os.name == "nt":
        import pywintypes
        import win32api
        import win32con

        params = subprocess.list2cmdline(argv[1:])
        try:
            win32api.ShellExecute(0, "runas", argv[0], params, cwd, win32con.SW_HIDE)
        except pywintypes.error as exc:
            if exc.winerror == 1223:
                raise OSError("Administrator approval was cancelled.") from exc
            raise OSError(f"Windows could not launch the worker (error {exc.winerror}).") from exc
        return 0

    flags = 0
    if os.name == "nt":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    process = subprocess.Popen(  # noqa: S603 - fixed, non-shell argv
        argv,
        cwd=cwd,
        creationflags=flags,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    )
    return process.pid


def python_worker_argv(job_id: int, data_dir: str | None = None) -> list[str]:
    """Command line for a worker process running one job."""
    argv = [sys.executable, "-m", "hth.cli", "worker", "--job", str(job_id)]
    if data_dir:
        argv.extend(["--data-dir", data_dir])
    return argv
