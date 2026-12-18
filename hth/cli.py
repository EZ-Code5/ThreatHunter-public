"""Command line entry points.

    python -m hth.cli serve [--port 8765] [--open]
    python -m hth.cli worker --job 12
    python -m hth.cli audit [--kind persistence] [--elevated]
    python -m hth.cli doctor

``serve`` stays unelevated forever. ``audit --elevated`` re-launches itself
through UAC and exits when the audit finishes.
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import webbrowser


def _free_port(start: int, host: str = "127.0.0.1") -> int:
    for port in range(start, start + 25):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
            except OSError:
                continue
            return port
    raise SystemExit(f"no free port found in {start}-{start + 25}")


def _existing_instance() -> tuple[int, str] | None:
    """Return ``(port, version)`` of a live instance started earlier, if any.

    ``run.bat`` launched twice used to leave two servers against one database. The
    recorded port is probed instead, so a second launch can reuse the first.
    """
    import urllib.request

    from . import config, db

    try:
        with db.session() as conn:
            port = config.get_meta(conn, "ui_port")
            version = config.get_meta(conn, "ui_version") or "unknown"
    except Exception:  # noqa: BLE001 - a missing/corrupt DB means "not running"
        return None
    if not port:
        return None
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/static/app.css", timeout=1.5):
            return int(port), str(version)
    except (OSError, ValueError):
        return None


def _listener_pid(port: int) -> int | None:
    """PID of the process listening on ``port``, if we can see it."""
    try:
        import psutil

        for connection in psutil.net_connections(kind="tcp"):
            if (
                connection.status == psutil.CONN_LISTEN
                and connection.laddr
                and int(connection.laddr.port) == port
                and connection.pid
            ):
                return int(connection.pid)
    except (psutil.AccessDenied, OSError):
        return None
    return None


def _stop_stale_instance(port: int) -> bool:
    """Stop an older-version server so the new code can take over.

    Only a process whose command line is this application's server is touched, so
    a recycled PID cannot make us kill something unrelated. Older builds did not
    record their PID, hence the port-owner fallback.
    """
    import time

    from . import config, db

    try:
        with db.session() as conn:
            pid = int(config.get_meta(conn, "ui_pid") or 0)
    except Exception:  # noqa: BLE001
        pid = 0

    for candidate in filter(None, (pid, _listener_pid(port))):
        try:
            import psutil

            process = psutil.Process(int(candidate))
            command = " ".join(process.cmdline()).lower()
        except Exception:  # noqa: BLE001 - gone, or access denied
            continue
        if "hth.cli" not in command or "serve" not in command:
            continue
        try:
            process.terminate()
            try:
                process.wait(timeout=5)
            except psutil.TimeoutExpired:
                process.kill()
        except Exception:  # noqa: BLE001
            continue
        break

    import urllib.request

    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/static/app.css", timeout=0.6):
                pass
        except OSError:
            return True
        time.sleep(0.3)
    return False


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from . import __version__, config, db
    from .app import create_app
    from .security.session import load_or_create_token

    config.PATHS.ensure()
    db.init_db()
    token = load_or_create_token(config.PATHS.token_path)

    # Only when no explicit port was requested: reuse a running instance instead
    # of starting a second server against the same database.
    if not args.port and not args.force:
        existing = _existing_instance()
        if existing:
            running_port, running_version = existing
            if running_version == __version__:
                url = f"http://127.0.0.1:{running_port}/auth?t={token}"
                print(f"Home Threat Hunter {__version__} is already running on port {running_port}.")
                print(f"Open (token required): {url}")
                if args.open:
                    webbrowser.open(url)
                return 0

            # An older server keeps its imported code in memory, so reusing it
            # would silently serve the previous version. Replace it.
            print(
                f"An older instance ({running_version}) is running on port {running_port}; "
                "stopping it so the new code can start."
            )
            if not _stop_stale_instance(running_port):
                print(
                    "Could not stop it automatically. Close that window, then run run.bat again."
                )
                return 1

    port = args.port or _free_port(8765)
    app = create_app(port=port)
    url = f"http://127.0.0.1:{port}/auth?t={token}"

    with db.session() as conn:
        config.set_meta(conn, "ui_port", str(port))
        config.set_meta(conn, "ui_version", __version__)
        config.set_meta(conn, "ui_pid", str(os.getpid()))

    print(f"Home Threat Hunter {__version__} listening on http://127.0.0.1:{port}")
    print(f"Open (token required): {url}")
    if args.open:
        webbrowser.open(url)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Analyse one file from the command line (used by the right-click verb)."""
    from . import config, db
    from .core import jobs

    path = str(args.path).strip().strip('"')
    config.PATHS.ensure()
    db.init_db()

    with db.session() as conn:
        job_id = jobs.create_job(conn, "filecheck", {"path": path})
    jobs.run_job(job_id)
    with db.session() as conn:
        job = jobs.get_job(conn, job_id)
        row = conn.execute(
            "SELECT * FROM file_checks WHERE job_id = ? ORDER BY id DESC LIMIT 1", (job_id,)
        ).fetchone()

    ok = job is not None and job["state"] == "done"
    if row is not None:
        report = (
            f"File      : {row['path']}\n"
            f"Type      : {row['filetype']}\n"
            f"Size      : {row['size']} bytes\n"
            f"SHA-256   : {row['sha256'] or '-'}\n"
            f"Signature : {row['sig_status'] or 'not applicable'}"
            + (f" ({row['signer']})\n" if row["signer"] else "\n")
            + f"Verdict   : {row['verdict']}"
            + (f"\nVirusTotal: {row['vt_positives']}/{row['vt_total']}" if row["vt_positives"] is not None else "")
            + (f"\nBazaar    : {row['mb_family']}" if row["mb_family"] else "")
        )
    else:
        report = f"Could not analyse {path}."
        if job is not None and job["error"]:
            report += f"\n{job['error']}"

    _notify("Home Threat Hunter", report)
    if args.open:
        if not _open_ui("/file-check"):
            _notify(
                "Home Threat Hunter",
                "Start the dashboard with run.bat to see the full report.",
            )
    return 0 if ok else 1


def _open_ui(path: str) -> bool:
    """Open one page in the browser, reusing the running server if there is one."""
    import urllib.request

    from . import config, db
    from .security.session import load_or_create_token

    with db.session() as conn:
        port = config.get_meta(conn, "ui_port")
    if not port:
        return False
    token = load_or_create_token(config.PATHS.token_path)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/static/app.css", timeout=2):
            pass
    except OSError:
        return False
    webbrowser.open(f"http://127.0.0.1:{port}/auth?t={token}&next={path}")
    return True


def _notify(title: str, message: str) -> None:
    """Console output normally, a message box under pythonw (right-click verb)."""
    if sys.executable.lower().endswith("pythonw.exe"):
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, message, title, 0x40)
            return
        except Exception:  # pragma: no cover - defensive
            pass
    print(message)


def cmd_worker(args: argparse.Namespace) -> int:
    from .core.jobs import run_job

    return run_job(args.job)


def _run_job(kind: str, params: dict | None = None, *, scheduled: bool = False) -> int:
    """Create a job and run it in this process (headless entry point)."""
    from . import config, db
    from .core import jobs

    config.PATHS.ensure()
    db.init_db()
    with db.session() as conn:
        job_id = jobs.create_job(conn, kind, params or {}, scheduled=scheduled)
    return jobs.run_job(job_id)


def cmd_scheduled(args: argparse.Namespace) -> int:
    if args.task == "scan":
        return _run_job("threatscan", {"mode": "quick"}, scheduled=True)
    return _run_job(args.task, scheduled=True)


def cmd_audit(args: argparse.Namespace) -> int:
    from . import config, db

    if args.elevated and os.name == "nt":
        from .core.winapi.runner import is_elevated, spawn_detached

        if not is_elevated():
            spawn_detached(
                [sys.executable, "-m", "hth.cli", "audit", *sys.argv[3:]], elevated=True
            )
            return 0

    config.PATHS.ensure()
    db.init_db()
    return _run_job(args.kind or "audit")


def cmd_feeds(args: argparse.Namespace) -> int:
    return _run_job("feeds")


def cmd_yara(args: argparse.Namespace) -> int:
    return _run_job("yara_update", {"package": args.package} if args.package else {})


def cmd_scan(args: argparse.Namespace) -> int:
    params: dict = {"mode": "full" if args.full else "quick"}
    if args.memory:
        params["memory"] = True
    if args.detach:
        from .core import jobs

        job_id = jobs.queue_and_spawn("threatscan", params, elevated=bool(args.elevated))
        print(f"scan queued as job {job_id} - follow it on the Threat scan page")
        return 0
    return _run_job("threatscan", params)


def cmd_stop(args: argparse.Namespace) -> int:
    """Stop a running dashboard or worker, so a hidden server can be closed."""
    import psutil

    stopped = 0
    for process in psutil.process_iter(["pid", "cmdline"]):
        command = " ".join(process.info.get("cmdline") or []).lower()
        if "hth.cli" in command and ("serve" in command or "worker" in command):
            try:
                process.terminate()
                stopped += 1
            except (psutil.Error, OSError):
                continue
    print(f"stopped {stopped} Home Threat Hunter process(es)")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from . import __version__, config, db
    from .core.winapi.runner import is_elevated

    print(f"Home Threat Hunter {__version__}")
    print(f"  python        : {sys.version.split()[0]} ({sys.executable})")
    print(f"  data dir      : {config.PATHS.data_dir}")
    print(f"  elevated      : {is_elevated()}")

    try:
        imported = []
        for module in ("fastapi", "uvicorn", "jinja2", "yara", "psutil", "win32crypt"):
            __import__(module)
            imported.append(module)
        print(f"  modules       : {', '.join(imported)}")
    except ImportError as exc:
        print(f"  modules       : MISSING - {exc}")
        return 1

    try:
        from .security import secrets

        print(f"  credential mgr: {'available' if secrets.available() else 'unavailable'}")
    except Exception as exc:  # pragma: no cover
        print(f"  credential mgr: error ({exc})")

    try:
        path = db.init_db()
        with db.session() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        print(f"  database      : {path} (schema v{version}, {findings} findings)")
    except Exception as exc:
        print(f"  database      : FAILED - {exc}")
        return 1

    print("  status        : ready")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from . import config, db
    from .core import report

    config.PATHS.ensure()
    db.init_db()
    with db.session() as conn:
        path = report.generate(conn, config.PATHS)
    print(f"report: {path}")
    if args.open:
        import webbrowser

        webbrowser.open(path.as_uri())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hth", description="Home Threat Hunter")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the local dashboard")
    serve.add_argument("--port", type=int, default=0)
    serve.add_argument("--open", action="store_true", help="open the browser at the token URL")
    serve.add_argument(
        "--force",
        action="store_true",
        help="start even if another instance is already running",
    )
    serve.set_defaults(func=cmd_serve)

    worker = sub.add_parser("worker", help="run one queued job (internal)")
    worker.add_argument("--job", type=int, required=True)
    worker.set_defaults(func=cmd_worker)

    scheduled = sub.add_parser("scheduled", help="run a registered background task")
    scheduled.add_argument("task", choices=("audit", "scan", "feeds"))
    scheduled.set_defaults(func=cmd_scheduled)

    audit = sub.add_parser("audit", help="run a collector without the UI")
    audit.add_argument("--kind", default="audit", help="audit|defender|security_baseline|persistence")
    audit.add_argument("--elevated", action="store_true", help="relaunch through UAC first")
    audit.set_defaults(func=cmd_audit)

    doctor = sub.add_parser("doctor", help="check the environment")
    doctor.set_defaults(func=cmd_doctor)

    check = sub.add_parser("check", help="analyse one file (right-click verb uses this)")
    check.add_argument("--path", required=True)
    check.add_argument("--open", action="store_true", help="open the report in the browser")
    check.set_defaults(func=cmd_check)

    feeds = sub.add_parser("feeds", help="update threat-intel indicators")
    feeds.set_defaults(func=cmd_feeds)

    yara_pack = sub.add_parser("yara", help="download and compile the YARA rule pack")
    yara_pack.add_argument("--package", choices=["core", "extended"], default=None)
    yara_pack.set_defaults(func=cmd_yara)

    scan = sub.add_parser("scan", help="run a threat scan without the UI")
    scan.add_argument("--full", action="store_true", help="scan every file, not just abused types")
    scan.add_argument("--memory", action="store_true", help="also scan process memory (needs admin)")
    scan.add_argument(
        "--detach",
        action="store_true",
        help="queue the scan and return immediately (no console window, follow it in the UI)",
    )
    scan.add_argument("--elevated", action="store_true", help="with --detach, run the worker as admin")
    scan.set_defaults(func=cmd_scan)

    stop = sub.add_parser("stop", help="stop a running dashboard or scan worker")
    stop.set_defaults(func=cmd_stop)

    report_cmd = sub.add_parser("report", help="write a self-contained HTML report")
    report_cmd.add_argument("--open", action="store_true", help="open it in the browser")
    report_cmd.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
