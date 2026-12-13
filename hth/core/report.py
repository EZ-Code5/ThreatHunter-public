"""Self-contained HTML report of the current state.

Everything is rendered through Jinja2 with autoescaping on, because feed content
and device names are untrusted input. The report is written under the app's data
directory and can be viewed from the UI or opened from the CLI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from .findings import utcnow

TEMPLATES = Path(__file__).resolve().parents[1] / "web" / "templates"


def _environment() -> Environment:
    from . import humanize

    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATES)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.finalize = humanize.display
    environment.filters["age"] = humanize.age
    environment.filters["when"] = humanize.when
    return environment


def _safe_json(value: str | None) -> Any:
    try:
        return json.loads(value or "null")
    except ValueError:
        return None


def _device_rows(conn: Any) -> list[dict[str, Any]]:
    rows = []
    for row in conn.execute("SELECT * FROM devices ORDER BY ip"):
        rows.append(
            {
                "ip": row["ip"],
                "mac": row["mac"],
                "vendor": row["vendor"] or "unknown",
                "device_type": row["device_type"] or "Unknown device",
                "hostname": row["hostname"] or "",
                "label": row["label"] or "",
                "trusted": bool(row["trusted"]),
                "ports": _safe_json(row["ports"]) or [],
                "risk": _safe_json(row["risk"]) or [],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }
        )
    return rows


def _breach_rows(conn: Any) -> list[dict[str, Any]]:
    rows = []
    for row in conn.execute("SELECT * FROM breaches ORDER BY breach_date DESC LIMIT 50"):
        rows.append(
            {
                "email": row["email"],
                "name": row["name"],
                "domain": row["domain"] or "",
                "breach_date": row["breach_date"] or "",
                "data_classes": _safe_json(row["data_classes"]) or [],
                "pwn_count": row["pwn_count"],
            }
        )
    return rows


def generate(conn: Any, paths: Any, *, kind: str = "full") -> Path:
    """Render the report and return its path."""
    findings = list(
        conn.execute(
            "SELECT * FROM findings WHERE status NOT IN ('resolved','false_positive')"
            " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1"
            " WHEN 'low' THEN 2 ELSE 3 END, last_seen DESC"
        )
    )
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for row in findings:
        counts[row["severity"]] = counts.get(row["severity"], 0) + 1

    report = {
        "generated_at": utcnow(),
        "version": __version__,
        "findings": findings,
        "counts": counts,
        "posture": list(conn.execute("SELECT * FROM security_state ORDER BY area, check_name")),
        "devices": _device_rows(conn),
        "quarantine": list(conn.execute("SELECT * FROM quarantine ORDER BY id DESC LIMIT 50")),
        "scans": list(conn.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 10")),
        "breaches": _breach_rows(conn),
        "emails": list(conn.execute("SELECT * FROM emails ORDER BY address")),
        "indicators": dict(
            (row["type"], row["n"])
            for row in conn.execute("SELECT type, COUNT(*) AS n FROM indicators GROUP BY type")
        ),
        "persistence": conn.execute(
            "SELECT COUNT(*) FROM persistence_entries WHERE enabled = 1"
        ).fetchone()[0],
        "rules": conn.execute("SELECT COUNT(*) FROM yara_rules").fetchone()[0],
    }

    html = _environment().get_template("report.html").render(**report)

    directory = Path(paths.data_dir) / "reports"
    directory.mkdir(parents=True, exist_ok=True)
    stamp = report["generated_at"].replace(":", "").replace("+", "-")
    destination = directory / f"report-{stamp}.html"
    destination.write_text(html, encoding="utf-8")

    conn.execute(
        "INSERT INTO reports (kind, path, created_at) VALUES (?, ?, ?)",
        (kind, str(destination), report["generated_at"]),
    )
    return destination


def list_reports(conn: Any, limit: int = 10) -> list[Any]:
    return list(conn.execute("SELECT * FROM reports ORDER BY id DESC LIMIT ?", (limit,)))


def read_report(conn: Any, report_id: int) -> tuple[str, str] | None:
    """Return ``(path, html)`` for serving one report."""
    row = conn.execute("SELECT path FROM reports WHERE id = ?", (report_id,)).fetchone()
    if row is None:
        return None
    path = Path(row["path"])
    if not path.is_file():
        return None
    return str(path), path.read_text(encoding="utf-8", errors="replace")


__all__ = ["generate", "list_reports", "read_report"]
