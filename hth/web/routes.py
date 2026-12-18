"""HTTP routes.

Interaction model: pages are server-rendered, mutations are htmx POSTs that
answer with ``HX-Redirect`` so the browser reloads a consistent page. Errors are
surfaced through ``?error=`` on the URL rather than a JSON body, which keeps the
UI usable without any client-side state.
"""

from __future__ import annotations

import hmac
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode
from uuid import uuid4

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

from .. import __version__, config, db
from ..collectors import (
    COLLECTOR_LABELS,
    COLLECTORS,
    accounts,
    certificates,
    changewatch,
    cis,
    connections,
    defender_action,
    domains,
    eventlog,
    filecheck,
    forensics,
    listeners,
    network,
    patch_posture,
    restore_health,
    software,
    software_uninstall,
    software_update,
    threatscan,
)
from ..collectors import persistence as persistence_collector
from ..core import (
    actions,
    assistant,
    attack,
    audits,
    charts,
    feedhealth,
    guidance,
    hardening,
    humanize,
    jobs,
    quarantine,
    report,
    setup,
    timeline,
    transfer,
    watchlist,
)
from ..core import admin as admin_engine
from ..core import anomaly as anomaly_engine
from ..core import digest as digest_engine
from ..core import findings as findings_engine
from ..core import incidents as incidents_engine
from ..core import verdict as verdict_engine
from ..intel import domain_reputation, geoip, loldrivers, lookups, virustotal, yaraforge
from ..intel import indicators as indicator_store
from ..security import secrets
from ..security.session import COOKIE_NAME

router = APIRouter()

NAV = [
    (
        "Overview",
        [
            ("dashboard", "/", "Dashboard", "dashboard"),
            ("findings", "/findings", "Findings", "alert"),
            ("triage", "/triage", "Triage", "check"),
            ("incidents", "/incidents", "Incidents", "layers"),
            ("timeline", "/timeline", "Timeline", "activity"),
        ],
    ),
    (
        "Detect",
        [
            ("threat-scan", "/threat-scan", "Threat scan", "radar"),
            ("yara-rules", "/yara-rules", "YARA rules", "search"),
            ("file-check", "/file-check", "File check", "file"),
            ("persistence", "/persistence", "Persistence", "layers"),
            ("changes", "/changes", "Changes", "activity"),
            ("event-logs", "/event-logs", "Event logs", "terminal"),
        ],
    ),
    (
        "Environment",
        [
            ("network", "/network", "Network", "globe"),
            ("map", "/map", "World map", "map"),
            ("domains", "/domains", "Domains", "search"),
            ("watchlist", "/watchlist", "Watchlist", "shield"),
            ("certificates", "/certificates", "Certificates", "shield"),
            ("listeners", "/listeners", "Open ports", "server"),
            ("software", "/software", "Software", "package"),
            ("accounts", "/accounts", "Accounts", "users"),
            ("cis", "/cis", "CIS baseline", "shield"),
            ("hardening", "/hardening", "Hardening", "check"),
        ],
    ),
    (
        "Records",
        [
            ("reports", "/reports", "Reports", "report"),
            ("audit", "/audit", "Audit log", "report"),
            ("glossary", "/glossary", "Glossary", "file"),
            ("setup", "/setup", "Setup", "check"),
            ("settings", "/settings", "Settings", "settings"),
        ],
    ),
]

PLACEHOLDERS: dict[str, tuple[str, str]] = {}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _chrome(conn) -> dict[str, Any]:
    """Counts for the persistent top bar and sidebar card."""
    review = findings_engine.review_counts(conn)
    counts = review["by_severity"]
    open_count = review["open"]
    feeds = feedhealth.summary(conn)
    summary = cis.summary(conn)
    feeds_short = f"{feeds['current']}/{feeds['enabled']}" if feeds["enabled"] else "none"
    ticker = "  ·  ".join(
        [
            f"{open_count} open finding{'s' if open_count != 1 else ''}",
            f"CIS {summary['score']}%",
            f"{feeds_short} feeds current",
        ]
    )
    return {
        "open": open_count,
        "high": counts["high"],
        "medium": counts["medium"],
        "feeds_age": feeds["age"],
        "feeds_short": feeds_short,
        "cis_score": summary["score"],
        "cis_grade": summary["grade"],
        "ticker": ticker,
        "alert": review["awaiting_by_severity"]["high"] > 0,
    }


def _render(request: Request, template: str, **context) -> HTMLResponse:
    context.setdefault("nav", NAV)
    context.setdefault("version", __version__)
    context.setdefault("notice", request.query_params.get("notice"))
    context.setdefault("error", request.query_params.get("error"))
    context.setdefault("page", "")
    with db.session() as conn:
        context.setdefault("theme", config.get_setting(conn, "theme", "dark"))
        if "side" not in context:
            side = _chrome(conn)
            context["side"] = side
            context.setdefault("ticker", side["ticker"])
            context.setdefault("ticker_alert", side["alert"])
        context.setdefault("admin_badge", admin_engine.status(conn))
    context.setdefault("clock_time", humanize.clock_now())
    templates = request.app.state.templates
    return templates.TemplateResponse(request, template, context)


def _redirect(path: str, *, notice: str | None = None, error: str | None = None) -> Response:
    """htmx-aware redirect: browser reloads, htmx navigates too."""
    params = []
    if notice:
        params.append(f"notice={quote(str(notice))}")
    if error:
        params.append(f"error={quote(str(error))}")
    url = path
    if params:
        separator = "&" if "?" in path else "?"
        url = f"{path}{separator}{'&'.join(params)}"
    response = Response(status_code=204)
    response.headers["HX-Redirect"] = url
    return response


def _settings(request: Request) -> dict:
    with db.session() as conn:
        return config.all_settings(conn)


def _security_state(conn) -> list:
    return list(
        conn.execute(
            "SELECT * FROM security_state ORDER BY"
            " CASE status WHEN 'fail' THEN 0 WHEN 'warn' THEN 1 WHEN 'ok' THEN 2 ELSE 3 END,"
            " area, check_name"
        )
    )


# --------------------------------------------------------------------------
# Auth bootstrap
# --------------------------------------------------------------------------


@router.get("/auth", include_in_schema=False)
def auth(request: Request, t: str | None = None, next: str | None = None) -> Response:
    """Exchange the persistent session token for an HttpOnly cookie.

    Without a valid token this returns instructions rather than a redirect, so
    the token is never disclosed to a process that merely opens the port.
    """
    expected = request.app.state.security.token
    if not t or not hmac.compare_digest(t, expected):
        return HTMLResponse(
            "<!doctype html><meta charset='utf-8'>"
            "<title>Home Threat Hunter</title>"
            "<body style=\"font-family:Segoe UI,sans-serif;max-width:52rem;margin:4rem auto\">"
            "<h1>Token required</h1>"
            "<p>Open the address printed by <code>run.bat</code>, or read "
            "<code>%LOCALAPPDATA%\\HomeThreatHunter\\session.token</code> and visit "
            "<code>/auth?t=&lt;token&gt;</code>.</p>"
            "</body>",
            status_code=401,
        )
    # Same-site relative paths only. Browsers normalise "\" to "/", so "/\evil"
    # would become the protocol-relative "//evil" - a real open-redirect trick.
    target = "/"
    if next and next.startswith("/") and not next.startswith("//"):
        if "\\" not in next and not any(ord(char) < 32 for char in next):
            target = next
    response = RedirectResponse(target, status_code=303)
    response.set_cookie(
        COOKIE_NAME,
        expected,
        httponly=True,
        samesite="strict",
        path="/",
        max_age=60 * 60 * 24 * 30,
    )
    return response


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    with db.session() as conn:
        review = findings_engine.review_counts(conn)
        counts = review["by_severity"]
        recent = findings_engine.list_findings(conn, status="open", limit=10)
        job_rows = jobs.recent_jobs(conn, limit=6)
        active = jobs.active_job(conn)
        persistence_stats = persistence_collector.store.stats(conn)
        state_rows = _security_state(conn)
        restore = restore_health.summary(conn)
        patch = patch_posture.summary(conn)
        failing = [row for row in state_rows if row["status"] in {"fail", "warn"}]
        total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        settings = config.all_settings(conn)
        last_job = conn.execute(
            "SELECT * FROM jobs WHERE state = 'done' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        last_audit = audits.latest(conn)
        attempt = audits.latest(conn, complete=False)
        coverage = audits.components(conn, attempt)
        cis_summary = cis.summary(conn)
        intel = _intel_status(conn)
        defender_state = defender_action.status(conn)
        cis_history = cis.history(conn, limit=14)
        cis_spark = charts.sparkline(
            [row["score"] for row in cis_history], width=110, height=28
        )
        geo_enabled = bool(settings.get("enable_geoip", True))
        map_view = connections.map_view(conn, enabled=geo_enabled)
        map_rows = connections.recent(conn, limit=6)
        digest = digest_engine.build(conn)

    stale_days: int | None = None
    if last_audit and last_audit["finished_at"]:
        try:
            finished = datetime.fromisoformat(str(last_audit["finished_at"]))
            stale_days = max(0, (datetime.now(UTC) - finished).days)
        except ValueError:
            stale_days = None

    verdict = verdict_engine.build(
        high=review["awaiting_by_severity"]["high"],
        medium=review["awaiting_by_severity"]["medium"],
        waiting=review["awaiting_review"],
        cis_score=cis_summary["score"],
        cis_total=cis_summary["total"],
        feeds_total=intel["total"],
        feeds_age_hours=intel["age_hours"],
        feed_problems=len(intel["problems"]),
        last_audit_days=stale_days,
        audit_state=attempt["state"] if attempt else None,
    )

    return _render(
        request,
        "dashboard.html",
        page="dashboard",
        counts=counts,
        recent=recent,
        job_rows=job_rows,
        active=active,
        persistence_stats=persistence_stats,
        state_rows=state_rows,
        restore=restore,
        patch=patch,
        failing=failing,
        total_findings=total_findings,
        settings=settings,
        last_job=last_job,
        labels=COLLECTOR_LABELS,
        review=review,
        cis=cis_summary,
        intel=intel,
        verdict=verdict,
        last_audit=last_audit,
        audit_attempt=attempt,
        audit_components=coverage,
        defender_state=defender_state,
        map_view=map_view,
        map_rows=map_rows,
        geo_enabled=geo_enabled,
        digest=digest,
        cis_spark=cis_spark,
        cis_history=cis_history,
        ai_ready=assistant.configured(settings),
    )


@router.post("/theme")
def switch_theme(value: str = Form(...), next: str = Form("/")) -> Response:
    chosen = value if value in {"dark", "light", "auto"} else "dark"
    with db.session() as conn:
        config.set_setting(conn, "theme", chosen)
    target = next if next.startswith("/") and not next.startswith("//") else "/"
    return _redirect(target)


# --------------------------------------------------------------------------
# Timeline
# --------------------------------------------------------------------------


@router.get("/timeline", response_class=HTMLResponse)
def timeline_page(request: Request, days: int = 30) -> HTMLResponse:
    window = days if days in {0, 7, 30, 90} else 30
    with db.session() as conn:
        rows = timeline.events(conn, days=window or None, limit=200)
        anomalies = anomaly_engine.detect(conn)
        settings = config.all_settings(conn)
    return _render(
        request,
        "timeline.html",
        page="timeline",
        rows=rows,
        days=window,
        anomalies=anomalies,
        ai_ready=assistant.configured(settings),
    )


# --------------------------------------------------------------------------
# Defender actions (user-initiated, unelevated, no settings changed)
# --------------------------------------------------------------------------


@router.post("/defender/update")
def defender_update() -> Response:
    try:
        jobs.queue_and_spawn("defender_action", {"action": "update"})
    except ValueError as exc:
        return _redirect("/", error=str(exc))
    return _redirect("/", notice="Updating Defender signatures in the background.")


@router.post("/defender/scan")
def defender_scan() -> Response:
    try:
        jobs.queue_and_spawn("defender_action", {"action": "scan"})
    except ValueError as exc:
        return _redirect("/", error=str(exc))
    return _redirect(
        "/", notice="Defender quick scan started. It can take several minutes."
    )


# --------------------------------------------------------------------------
# Setup checklist
# --------------------------------------------------------------------------


@router.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        steps = setup.checklist(conn)
    return _render(
        request,
        "setup.html",
        page="setup",
        steps=steps,
        summary=setup.summary(steps),
    )


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------


@router.get("/findings", response_class=HTMLResponse)
def findings_page(
    request: Request,
    severity: str | None = None,
    module: str | None = None,
    status: str | None = None,
    q: str | None = None,
    days: str | None = None,
    offset: int = 0,
) -> HTMLResponse:
    if not 0 <= offset <= 2**63 - 1:
        return _redirect("/findings", error="Invalid page offset")
    with db.session() as conn:
        limit = int(config.get_setting(conn, "rows_per_page", 100))
        try:
            rows = findings_engine.list_findings(
                conn,
                severity=severity,
                module=module,
                status=status,
                query=q,
                days=days or None,
                limit=limit + 1,
                offset=offset,
            )
        except ValueError as exc:
            return _redirect("/findings", error=str(exc))
        more = len(rows) > limit
        rows = rows[:limit]
        modules = [row["module"] for row in conn.execute("SELECT DISTINCT module FROM findings")]
        counts = findings_engine.severity_counts(conn)
        settings = config.all_settings(conn)
    return _render(
        request,
        "findings.html",
        page="findings",
        previous_url=("/findings?" + request.url.include_query_params(offset=max(0, offset - limit)).query
                      if offset else None),
        next_url="/findings?" + request.url.include_query_params(offset=offset + limit).query if more else None,
        rows=rows,
        counts=counts,
        severity=severity or "",
        module=module or "",
        status=status or "",
        query=q or "",
        days=days or "",
        modules=sorted(modules),
        ai_ready=assistant.configured(settings),
        evidence_paths=_evidence_paths(rows),
        guides={
            row["id"]: guidance.for_key(
                row["guidance_key"] or row["entity_ref"], module=row["module"]
            )
            for row in rows
        },
        techniques={
            row["id"]: attack.for_finding(
                module=row["module"],
                guidance_key=row["guidance_key"],
                evidence=_evidence_object(row),
            )
            for row in rows
        },
    )


def _evidence_object(row: Any) -> dict:
    try:
        parsed = json.loads(row["evidence"] or "{}")
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


@router.get("/findings/export")
def export_findings(
    severity: str | None = None,
    module: str | None = None,
    status: str | None = None,
    q: str | None = None,
    days: str | None = None,
    format: str = "csv",
) -> Response:
    """CSV or JSON export of the findings currently in view."""
    import csv
    import io

    with db.session() as conn:
        try:
            rows = findings_engine.list_findings(
                conn,
                severity=severity,
                module=module,
                status=status,
                query=q,
                days=days or None,
                limit=100_000,
            )
        except ValueError as exc:
            return Response(str(exc), status_code=400)

    records = []
    for row in rows:
        evidence = _evidence_object(row)
        techniques = attack.for_finding(
            module=row["module"], guidance_key=row["guidance_key"], evidence=evidence
        )
        records.append(
            {
                "id": row["id"],
                "severity": row["severity"],
                "module": row["module"],
                "status": row["status"],
                "title": row["title"],
                "description": row["description"],
                "occurrences": row["occurrences"],
                "first_seen_utc": row["first_seen"],
                "last_seen_utc": row["last_seen"],
                "attack": attack.label(techniques),
                "evidence": evidence,
            }
        )

    if format.lower() == "json":
        payload = json.dumps(records, indent=2, default=str)
        return Response(
            payload,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="findings.json"'},
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "id",
            "severity",
            "module",
            "status",
            "title",
            "description",
            "occurrences",
            "first_seen_utc",
            "last_seen_utc",
            "attack",
            "evidence",
        ]
    )
    for record in records:
        writer.writerow(
            [
                record["id"],
                record["severity"],
                record["module"],
                record["status"],
                record["title"],
                record["description"],
                record["occurrences"],
                record["first_seen_utc"],
                record["last_seen_utc"],
                record["attack"],
                json.dumps(record["evidence"], default=str),
            ]
        )
    return Response(
        buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="findings.csv"'},
    )


def _evidence_paths(rows: list) -> dict[int, str]:
    """Map finding id -> a quarantineable path, when the evidence has one."""
    import json

    paths: dict[int, str] = {}
    for row in rows:
        try:
            evidence = json.loads(row["evidence"] or "{}")
        except ValueError:
            continue
        candidate = evidence.get("path") if isinstance(evidence, dict) else None
        if isinstance(candidate, str) and candidate:
            paths[row["id"]] = candidate
    return paths


@router.get("/findings/{finding_id}/panel", response_class=HTMLResponse)
def finding_panel(request: Request, finding_id: int) -> HTMLResponse:
    """The evidence drawer; HTMX swaps this into the side panel."""
    with db.session() as conn:
        row = findings_engine.get_finding(conn, finding_id)
        if row is None:
            return HTMLResponse("Finding not found", status_code=404)
        settings = config.all_settings(conn)
        evidence = _evidence_object(row)
        guide = guidance.for_key(
            row["guidance_key"] or row["entity_ref"], module=row["module"]
        )
        techniques = attack.for_finding(
            module=row["module"],
            guidance_key=row["guidance_key"],
            evidence=evidence,
        )
        evidence_path = _evidence_paths([row]).get(row["id"])
    return request.app.state.templates.TemplateResponse(
        request,
        "partials/finding_panel.html",
        {
            "row": row,
            "evidence": evidence,
            "evidence_text": json.dumps(evidence, indent=2, sort_keys=True),
            "guide": guide,
            "techniques": techniques,
            "evidence_path": evidence_path,
            "ai_ready": assistant.configured(settings),
            "yara_rules": assistant.yara_rule_names(evidence),
        },
    )


@router.post("/findings/{finding_id}/explain")
def explain_finding(
    request: Request, finding_id: int, refresh: str | None = Form(None)
) -> HTMLResponse:
    with db.session() as conn:
        row = findings_engine.get_finding(conn, finding_id)
        if row is None:
            return HTMLResponse("Finding not found", status_code=404)
        settings = config.all_settings(conn)
        try:
            result = assistant.explain_finding(
                conn, row, settings, force=refresh == "1"
            )
        except assistant.AssistantUnavailable as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_summary.html",
        {"row": row, "result": result, "kind": "finding"},
    )


@router.post("/ai/changes")
def ai_changes(request: Request, refresh: str | None = Form(None)) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.changed_since_yesterday(
                conn, settings, force=refresh == "1"
            )
        except assistant.AssistantUnavailable as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request, "partials/ai_changes.html", {"result": result}
    )


@router.post("/ai/anomalies")
def ai_anomalies(request: Request, refresh: str | None = Form(None)) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.explain_anomalies(
                conn, settings, force=refresh == "1"
            )
        except assistant.AssistantUnavailable as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request, "partials/ai_anomalies.html", {"result": result}
    )


@router.post("/ai/posture")
def ai_posture(
    request: Request,
    question: str = Form(""),
    refresh: str | None = Form(None),
) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.answer_posture(
                conn, question, settings, force=refresh == "1"
            )
        except (assistant.AssistantUnavailable, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_posture.html",
        {"result": result, "question": question},
    )


@router.post("/triage/ask")
def ask_triage_group(
    request: Request,
    ids: str = Form(""),
    question: str = Form(""),
    refresh: str | None = Form(None),
) -> HTMLResponse:
    parsed = [int(part) for part in ids.split(",") if part.strip().isdigit()]
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.answer_group_question(
                conn, parsed, question, settings, force=refresh == "1"
            )
        except (assistant.AssistantUnavailable, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_group_answer.html",
        {
            "result": result,
            "ids": ids,
            "question": question,
            "group_key": ids.replace(",", "-"),
        },
    )


@router.get("/ai/context/panel", response_class=HTMLResponse)
def ai_context_panel(request: Request, kind: str = "", key: str = "") -> HTMLResponse:
    if kind not in {
        "domain",
        "software",
        "software_update",
        "software_uninstall",
        "certificate",
        "timeline",
    } or not key.strip():
        return HTMLResponse("Unknown context", status_code=400)
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            facts = assistant.context_facts(conn, kind, key.strip())
        except ValueError:
            return HTMLResponse("Unknown context", status_code=400)
    label = (
        facts.get("title")
        or facts.get("subject")
        or facts.get("domain")
        or facts.get("package")
        or facts.get("name")
        or key.strip()
    )
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ask_context.html",
        {
            "kind": kind,
            "key": key.strip(),
            "label": label,
            "ai_ready": assistant.configured(settings),
        },
    )


@router.post("/ai/context/ask")
def ai_context_ask(
    request: Request,
    kind: str = Form(""),
    key: str = Form(""),
    question: str = Form(""),
    refresh: str | None = Form(None),
) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.answer_context(
                conn, kind, key, question, settings, force=refresh == "1"
            )
        except (assistant.AssistantUnavailable, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_context.html",
        {"result": result, "kind": kind, "key": key, "question": question},
    )


@router.get("/findings/{finding_id}/ai", response_class=HTMLResponse)
def finding_ai_panel(request: Request, finding_id: int) -> HTMLResponse:
    with db.session() as conn:
        row = findings_engine.get_finding(conn, finding_id)
        if row is None:
            return HTMLResponse("Finding not found", status_code=404)
        settings = config.all_settings(conn)
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ask_finding.html",
        {"row": row, "ai_ready": assistant.configured(settings)},
    )


@router.post("/ai/yara-rule")
def ai_yara_rule(
    request: Request, name: str = Form(""), refresh: str | None = Form(None)
) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.explain_yara_rule_name(
                conn, name, settings, force=refresh == "1"
            )
        except (assistant.AssistantUnavailable, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_yara_rule.html",
        {"result": result, "name": name},
    )


@router.post("/findings/{finding_id}/explain-yara")
def explain_yara(
    request: Request, finding_id: int, refresh: str | None = Form(None)
) -> HTMLResponse:
    with db.session() as conn:
        row = findings_engine.get_finding(conn, finding_id)
        if row is None:
            return HTMLResponse("Finding not found", status_code=404)
        settings = config.all_settings(conn)
        try:
            result = assistant.explain_yara_rule(
                conn, row, settings, force=refresh == "1"
            )
        except (assistant.AssistantUnavailable, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_yara.html",
        {
            "row": row,
            "result": result,
            "rules": assistant.yara_rule_names(
                _evidence_object(row)
            ),
        },
    )


@router.post("/findings/{finding_id}/ask")
def ask_finding(
    request: Request,
    finding_id: int,
    question: str = Form(""),
    refresh: str | None = Form(None),
) -> HTMLResponse:
    with db.session() as conn:
        row = findings_engine.get_finding(conn, finding_id)
        if row is None:
            return HTMLResponse("Finding not found", status_code=404)
        settings = config.all_settings(conn)
        try:
            result = assistant.answer_question(
                conn, row, question, settings, force=refresh == "1"
            )
        except (assistant.AssistantUnavailable, ValueError) as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_answer.html",
        {"row": row, "result": result, "question": question},
    )


@router.post("/findings/{finding_id}/status")
def set_finding_status(finding_id: int, status: str = Form(...)) -> Response:
    try:
        with db.session() as conn:
            added = findings_engine.triage(conn, finding_id, status)
    except ValueError as exc:
        return _redirect("/findings", error=str(exc))
    if status == "false_positive":
        if added:
            kinds = ", ".join(f"{kind} {value}" for kind, value in added)
            return _redirect(
                "/findings",
                notice=f"Marked false positive and allow-listed: {kinds}. Future scans ignore it.",
            )
        return _redirect(
            "/findings",
            notice="Marked false positive. Nothing to allow-list for this finding.",
        )
    return _redirect("/findings", notice=f"Finding marked {status.replace('_', ' ')}.")


# --------------------------------------------------------------------------
# Triage inbox
# --------------------------------------------------------------------------


@router.get("/triage", response_class=HTMLResponse)
def triage_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        groups = findings_engine.triage_groups(conn)
        counts = findings_engine.review_counts(conn)["awaiting_by_severity"]
        settings = config.all_settings(conn)
        total = sum(counts.values())
    return _render(
        request,
        "triage.html",
        page="triage",
        groups=groups,
        counts=counts,
        total=total,
        ai_ready=assistant.configured(settings),
    )


@router.get("/incidents", response_class=HTMLResponse)
def incidents_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        clusters = incidents_engine.build(conn)
        settings = config.all_settings(conn)
        expected = config.get_setting(conn, "incident_expected_entities", []) or []
    return _render(
        request,
        "incidents.html",
        page="incidents",
        incidents=clusters,
        expected=expected,
        ai_ready=assistant.configured(settings),
    )


@router.get("/incidents/{incident_id}", response_class=HTMLResponse)
def incident_detail(request: Request, incident_id: str) -> HTMLResponse:
    with db.session() as conn:
        clusters = incidents_engine.build(conn)
        incident = next((item for item in clusters if item["id"] == incident_id), None)
        if incident is None:
            return HTMLResponse("Incident not found", status_code=404)
        settings = config.all_settings(conn)
        members = sorted(
            incident["members"],
            key=lambda item: (str(item["first_seen"] or ""), int(item["id"])),
        )
        earliest = min(str(item["first_seen"] or "") for item in members)
        latest = max(str(item["last_seen"] or "") for item in members)
        related = [
            event
            for event in timeline.events(conn, days=None, limit=300)
            if event["kind"] != "finding" and earliest <= event["ts"] <= latest
        ][:40]
        timeline_rows = [
            {
                "ts": str(item["first_seen"] or ""),
                "kind": "finding",
                "title": item["title"],
                "detail": f"{item['module']} · {item['status']}",
                "severity": item["severity"],
            }
            for item in members
        ]
        timeline_rows += [
            {
                "ts": event["ts"],
                "kind": event["kind"],
                "title": event["title"],
                "detail": event["detail"],
                "severity": "",
            }
            for event in related
        ]
        timeline_rows.sort(key=lambda item: item["ts"])
    return _render(
        request,
        "incident_detail.html",
        page="incidents",
        incident=incident,
        members=members,
        timeline_rows=timeline_rows,
        ai_ready=assistant.configured(settings),
    )


@router.post("/incidents/ignore")
def ignore_incident_entity(entity: str = Form("")) -> Response:
    value = " ".join(str(entity or "").split())[:300]
    if not value or value.split(":", 1)[0] not in {
        "path", "hash", "host", "ip", "service", "task", "extension", "extension_id"
    }:
        return _redirect("/incidents", error="Unknown evidence entity.")
    with db.session() as conn:
        current = list(config.get_setting(conn, "incident_expected_entities", []) or [])
        if value not in current:
            current.append(value)
            config.set_setting(conn, "incident_expected_entities", current[-100:])
    return _redirect("/incidents", notice="Entity marked as expected; clusters using it are hidden.")


@router.post("/incidents/unignore")
def unignore_incident_entity(entity: str = Form("")) -> Response:
    value = str(entity or "").strip()
    with db.session() as conn:
        current = [
            item
            for item in (config.get_setting(conn, "incident_expected_entities", []) or [])
            if item != value
        ]
        config.set_setting(conn, "incident_expected_entities", current)
    return _redirect("/incidents", notice="Entity removed from the expected list.")


@router.post("/triage/explain")
def explain_triage_group(
    request: Request, ids: str = Form(""), refresh: str | None = Form(None)
) -> HTMLResponse:
    parsed = [int(part) for part in ids.split(",") if part.strip().isdigit()]
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.summarize_group(
                conn, parsed, settings, force=refresh == "1"
            )
        except assistant.AssistantUnavailable as exc:
            result = {"ok": False, "error": str(exc)}
        except ValueError as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/ai_group_summary.html",
        {"result": result, "ids": ids, "group_key": ids.replace(",", "-")},
    )


@router.post("/triage/status")
def triage_status(
    ids: str = Form(""),
    status: str = Form(...),
    next: str = Form("/triage"),
) -> Response:
    parsed = [int(part) for part in ids.split(",") if part.strip().isdigit()]
    try:
        with db.session() as conn:
            changed = findings_engine.set_status_many(conn, parsed, status)
    except ValueError as exc:
        return _redirect("/triage", error=str(exc))
    if not changed:
        return _redirect("/triage", error="Nothing was selected.")
    target = next if next.startswith("/") and not next.startswith("//") else "/triage"
    label = status.replace("_", " ")
    return _redirect(target, notice=f"{changed} finding(s) marked {label}.")


# --------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------


@router.get("/persistence", response_class=HTMLResponse)
def persistence_page(request: Request, location: str | None = None) -> HTMLResponse:
    with db.session() as conn:
        limit = int(config.get_setting(conn, "rows_per_page", 100))
        rows = persistence_collector.store.list_entries(
            conn, location=location or None, limit=limit
        )
        stats = persistence_collector.store.stats(conn)
        rendered = len(rows)
        locations = [
            row["location"]
            for row in conn.execute(
                "SELECT DISTINCT location FROM persistence_entries ORDER BY location"
            )
        ]
        last_scan = audits.last_collection(conn, "persistence")
        disabled = conn.execute(
            "SELECT COUNT(*) FROM persistence_entries WHERE disabled_action_id IS NOT NULL"
        ).fetchone()[0]
    return _render(
        request,
        "persistence.html",
        page="persistence",
        rows=rows,
        stats=stats,
        locations=locations,
        location=location or "",
        last_scan=last_scan,
        disabled_count=disabled,
        shown=rendered,
        limit=limit,
    )


@router.post("/persistence/{entry_id}/disable")
def disable_persistence(entry_id: int) -> Response:
    with db.session() as conn:
        ctx = _collector_context(conn)
        try:
            persistence_collector.disable_entry(ctx, entry_id)
        except NotImplementedError as exc:
            return _redirect("/persistence", error=str(exc))
        except PermissionError as exc:
            return _redirect(
                "/persistence",
                error=f"{exc} Administrator rights are required for this entry.",
            )
        except (ValueError, FileNotFoundError) as exc:
            return _redirect("/persistence", error=str(exc))
    return _redirect("/persistence", notice="Entry disabled. It can be restored from the audit log.")


# --------------------------------------------------------------------------
# Jobs
# --------------------------------------------------------------------------


@router.post("/jobs/{kind}")
def start_job(kind: str, elevated: str | None = Form(None)) -> Response:
    if kind not in COLLECTORS:
        return _redirect("/", error=f"Unknown job: {kind}")
    if kind == "refresh":
        with db.session() as conn:
            active = jobs.active_job(conn)
        if active is not None:
            return _redirect(
                "/",
                error=(
                    "A job is already running. Wait for it to finish or cancel it before "
                    "starting Refresh & scan."
                ),
            )
    try:
        jobs.queue_and_spawn(kind, elevated=bool(elevated))
    except ValueError as exc:
        return _redirect("/", error=str(exc))
    if kind == "domain_update":
        # Stay on the same time window and filter while the DNS worker finishes.
        return Response(status_code=204, headers={"HX-Refresh": "true"})
    label = COLLECTOR_LABELS.get(kind, kind)
    suffix = " (a UAC prompt will appear)" if elevated else ""
    return _redirect("/", notice=f"Started: {label}{suffix}.")


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: int) -> Response:
    with db.session() as conn:
        ok = jobs.request_cancel(conn, job_id)
    if not ok:
        return _redirect("/", error="That job is no longer running.")
    return _redirect("/", notice="Cancelling after the current step.")


@router.get("/jobs/status", response_class=HTMLResponse)
def jobs_status(request: Request) -> HTMLResponse:
    with db.session() as conn:
        active = jobs.active_job(conn)
        rows = jobs.recent_jobs(conn, limit=5)
        counts = findings_engine.severity_counts(conn)
        steps: list[Any] = []
        step_job = None
        if active is not None and active["kind"] == "refresh":
            steps = jobs.steps_for(conn, int(active["id"]))
            step_job = active
        elif active is None:
            latest = conn.execute(
                "SELECT * FROM jobs WHERE kind = 'refresh' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if latest is not None:
                steps = jobs.steps_for(conn, int(latest["id"]))
                step_job = latest
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "partials/jobs.html",
        {
            "rows": rows,
            "active": active,
            "labels": COLLECTOR_LABELS,
            "counts": counts,
            "steps": steps,
            "step_job": step_job,
        },
    )


@router.get("/security/status", response_class=HTMLResponse)
def security_status(request: Request) -> HTMLResponse:
    with db.session() as conn:
        rows = _security_state(conn)
    templates = request.app.state.templates
    return templates.TemplateResponse(request, "partials/security_state.html", {"state_rows": rows})


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request) -> HTMLResponse:
    from ..integration import shellmenu, taskscheduler
    from ..integration.toast import available as toast_available

    with db.session() as conn:
        settings = config.all_settings(conn)
        extra_paths = [root.path for root in changewatch.extra_roots(conn)]
        scheduled = taskscheduler.installed(conn)
        schedule_tasks = taskscheduler.rows(conn, settings)
    return _render(
        request,
        "settings.html",
        page="settings",
        settings=settings,
        extra_paths=extra_paths,
        scan_paths=[str(item) for item in (settings.get("scan_paths") or [])],
        scan_exclusions=[str(item) for item in (settings.get("scan_exclusions") or [])],
        shell_verb=shellmenu.current(),
        secret_status=secrets.describe_all(),
        keyring_ok=secrets.available(),
        schedule_installed=bool(scheduled),
        schedule_tasks=schedule_tasks,
        toast_ready=toast_available(),
    )


@router.get("/settings/export")
def export_settings() -> Response:
    with db.session() as conn:
        bundle = transfer.export_bundle(conn)
    body = json.dumps(bundle, indent=2, sort_keys=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Response(
        body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="hth-settings-{stamp}.json"'
        },
    )


@router.post("/settings/import")
async def import_settings(
    file: UploadFile = File(...), replace: str | None = Form(None)
) -> Response:
    raw = await file.read(transfer.MAX_IMPORT_BYTES + 1)
    if len(raw) > transfer.MAX_IMPORT_BYTES:
        return _redirect("/settings", error="Bundle is larger than 2 MB.")
    try:
        payload = json.loads(raw.decode("utf-8"))
        with db.session() as conn:
            counts = transfer.import_bundle(conn, payload, replace=replace == "1")
    except (ValueError, UnicodeDecodeError) as exc:
        return _redirect("/settings", error=f"Import failed: {exc}")
    return _redirect(
        "/settings",
        notice=(
            "Imported "
            f"{counts['settings']} setting(s), {counts['allowlist']} allow-list entr(ies), "
            f"{counts['watchlist']} watchlist entr(ies), "
            f"{counts['triage']} triage decision(s)."
            + (f" Skipped {counts['skipped_resolutions']} older resolution(s) of unknown origin."
               if counts.get("skipped_resolutions") else "")
        ),
    )


@router.post("/settings/ai")
async def save_ai_settings(request: Request) -> Response:
    form = await request.form()
    base_url = str(form.get("ai_base_url") or "").strip().rstrip("/")
    model = str(form.get("ai_model") or "").strip()
    if base_url:
        try:
            assistant.validate_base_url(base_url)
        except assistant.AssistantUnavailable as exc:
            return _redirect("/settings", error=str(exc))
    with db.session() as conn:
        config.set_setting(conn, "ai_enabled", "ai_enabled" in form)
        config.set_setting(conn, "ai_base_url", base_url)
        config.set_setting(conn, "ai_model", model)
    return _redirect("/settings", notice="Local AI settings saved.")


@router.post("/settings/ai/test")
def test_ai_connection() -> Response:
    with db.session() as conn:
        settings = config.all_settings(conn)
    try:
        models = assistant.test_connection(settings)
    except assistant.AssistantUnavailable as exc:
        return _redirect("/settings", error=str(exc))
    return _redirect(
        "/settings",
        notice=f"Local AI reachable: {len(models)} model(s), first: {models[0] if models else 'none'}.",
    )


@router.post("/ai/brief")
def ai_brief(request: Request, refresh: str | None = Form(None)) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            result = assistant.daily_brief(conn, settings, force=refresh == "1")
        except assistant.AssistantUnavailable as exc:
            result = {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            result = {"ok": False, "error": f"Local AI failed: {type(exc).__name__}"}
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request, "partials/ai_brief.html", {"result": result}
    )


@router.post("/findings/ai-filter")
def findings_ai_filter(question: str = Form("")) -> Response:
    with db.session() as conn:
        settings = config.all_settings(conn)
        modules = [
            row["module"] for row in conn.execute("SELECT DISTINCT module FROM findings")
        ]
        try:
            filters = assistant.parse_filter(question, settings, sorted(modules))
        except assistant.AssistantUnavailable as exc:
            return _redirect("/findings", error=str(exc))
        except ValueError as exc:
            return _redirect("/findings", error=str(exc))
        except Exception as exc:  # noqa: BLE001 - the local model must never crash a page
            return _redirect("/findings", error=f"Local AI failed: {type(exc).__name__}")
    if not filters:
        return _redirect(
            "/findings", notice="No filters found in that question; showing all findings."
        )
    return _redirect(
        f"/findings?{urlencode(filters)}", notice="Local AI applied a plain-English filter."
    )


@router.post("/settings")
async def save_settings(request: Request) -> Response:
    form = await request.form()
    boolean_keys = {
        "persistence_include_services",
        "persistence_include_wmi",
        "persistence_include_extensions",
        "persistence_include_tasks",
        "enable_virustotal",
        "enable_malwarebazaar",
        "enable_geoip",
        "enable_urlhaus",
        "enable_openphish",
    }
    numeric_keys = {
        "retention_days",
        "rows_per_page",
        "indicator_max_age_days",
        "scan_size_limit_mb",
        "scan_max_files",
    }
    theme = str(form.get("theme") or "auto")
    package = str(form.get("yara_package") or "core")
    try:
        with db.session() as conn:
            for key in boolean_keys:
                config.set_setting(conn, key, key in form)
            for key in numeric_keys:
                raw = form.get(key)
                if raw is None or str(raw).strip() == "":
                    continue
                config.set_setting(conn, key, int(str(raw)))
            config.set_setting(conn, "notify_min_severity", str(form.get("notify_min_severity") or "high"))
            config.set_setting(conn, "theme", theme if theme in {"auto", "light", "dark"} else "dark")
            config.set_setting(conn, "yara_package", package if package in {"core", "extended"} else "core")
            config.set_setting(conn, "watch_paths", _parse_path_list(str(form.get("watch_paths") or "")))
            config.set_setting(conn, "scan_paths", _parse_path_list(str(form.get("scan_paths") or "")))
            config.set_setting(
                conn, "scan_exclusions", _parse_path_list(str(form.get("scan_exclusions") or ""))
            )
    except ValueError as exc:
        return _redirect("/settings", error=f"Invalid value: {exc}")
    return _redirect("/settings", notice="Settings saved.")


@router.post("/settings/secret")
async def save_secret(request: Request) -> Response:
    form = await request.form()
    name = str(form.get("name") or "")
    value = str(form.get("value") or "")
    if name not in secrets.SECRET_KEYS:
        return _redirect("/settings", error="Unknown credential name.")
    if not secrets.available():
        return _redirect("/settings", error="Windows Credential Manager is unavailable.")
    if not secrets.set_secret(name, value):
        return _redirect("/settings", error="Could not write to Credential Manager.")
    return _redirect("/settings", notice="Credential saved in Windows Credential Manager.")


@router.post("/settings/shell-verb")
def toggle_shell_verb(enable: str = Form(...)) -> Response:
    """Install or remove the right-click context-menu entry (logged + undoable)."""
    try:
        with db.session() as conn:
            if enable == "1":
                actions.enable_shell_verb(conn)
                message = 'Right-click entry added: "Check with ThreatHunter".'
            else:
                actions.disable_shell_verb(conn)
                message = "Right-click entry removed."
    except PermissionError as exc:
        return _redirect("/settings", error=str(exc))
    return _redirect("/settings", notice=message)


# --------------------------------------------------------------------------
# Audit log / undo
# --------------------------------------------------------------------------


@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        rows = actions.list_actions(conn)
        allow = actions.list_allowlist(conn)
        entries = quarantine.list_entries(conn, limit=50)
    return _render(
        request, "audit.html", page="audit", rows=rows, allow=allow, entries=entries
    )


@router.post("/actions/{action_id}/undo")
def undo(action_id: int, next_page: str = Form("/audit", alias="next")) -> Response:
    target = next_page if next_page in {"/audit", "/persistence", "/hardening"} else "/audit"
    with db.session() as conn:
        row = conn.execute("SELECT undo FROM actions WHERE id = ?", (action_id,)).fetchone()
        payload: dict = {}
        if row is not None:
            try:
                payload = json.loads(row["undo"] or "{}")
            except (TypeError, ValueError):
                payload = {}
        if payload.get("operation") == "hardening_restore":
            try:
                jobs.queue_and_spawn(
                    "hardening",
                    {
                        "action": payload.get("action"),
                        "undo": True,
                        "backup": payload.get("backup"),
                        "action_id": action_id,
                    },
                    elevated=True,
                )
            except ValueError as exc:
                return _redirect(target, error=str(exc))
            return _redirect(
                target,
                notice="Approve the UAC prompt to restore the previous system setting.",
            )
        try:
            actions.undo_action(conn, action_id)
        except (ValueError, PermissionError, FileNotFoundError) as exc:
            return _redirect(target, error=str(exc))
    return _redirect(target, notice="Action reversed.")


# --------------------------------------------------------------------------
# Reversible hardening
# --------------------------------------------------------------------------


@router.get("/hardening", response_class=HTMLResponse)
def hardening_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        cards = hardening.cards(conn)
        active = jobs.active_job(conn, "hardening")
    return _render(
        request,
        "hardening.html",
        page="hardening",
        cards=cards,
        active=active,
    )


@router.post("/hardening/apply")
def hardening_apply(
    action: str = Form(...),
    confirm: str | None = Form(None),
) -> Response:
    if action not in hardening.ACTIONS:
        return _redirect("/hardening", error="Unknown hardening action.")
    if confirm != "1":
        return _redirect("/hardening", error="Tick the confirmation box first.")
    with db.session() as conn:
        if jobs.active_job(conn, "hardening") is not None:
            return _redirect(
                "/hardening", error="A hardening change is already running; approve or cancel it first."
            )
    try:
        jobs.queue_and_spawn("hardening", {"action": action}, elevated=True)
    except ValueError as exc:
        return _redirect("/hardening", error=str(exc))
    return _redirect(
        "/hardening",
        notice=(
            "Approve the UAC prompt. The current values are backed up before anything "
            "changes, and the audit log can restore them."
        ),
    )


# --------------------------------------------------------------------------
# Change watcher
# --------------------------------------------------------------------------


@router.get("/changes", response_class=HTMLResponse)
def changes_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        limit = int(config.get_setting(conn, "rows_per_page", 100))
        stats = changewatch.stats(conn)
        roots = changewatch.watched_roots(conn)
        pending = [
            row
            for row in findings_engine.list_findings(conn, module="changewatch", limit=limit)
            if row["status"] == "new"
        ]
        extra = [root.path for root in changewatch.extra_roots(conn)]
        last_scan = audits.last_collection(conn, "changewatch")
    return _render(
        request,
        "changes.html",
        page="changes",
        stats=stats,
        roots=roots,
        pending=pending,
        extra=extra,
        last_scan=last_scan,
    )


@router.post("/changes/accept")
def accept_change(root: str = Form(...), rel_path: str = Form(...)) -> Response:
    try:
        with db.session() as conn:
            message = changewatch.accept_change(conn, root, rel_path)
    except (OSError, ValueError) as exc:
        return _redirect("/changes", error=str(exc))
    return _redirect("/changes", notice=message)


@router.post("/changes/roots")
def add_watch_path(path: str = Form(...)) -> Response:
    candidate = str(path).strip().strip('"')
    if not candidate:
        return _redirect("/changes", error="Enter a path to watch.")
    expanded = os.path.expandvars(candidate)
    if not Path(expanded).exists():
        return _redirect("/changes", error=f"Path does not exist: {expanded}")
    with db.session() as conn:
        current = [root.path for root in changewatch.extra_roots(conn)]
        if expanded in current:
            return _redirect("/changes", error="That path is already watched.")
        current.append(expanded)
        config.set_setting(conn, "watch_paths", current)
    return _redirect("/changes", notice=f"Now watching {expanded}.")


@router.post("/changes/roots/remove")
def remove_watch_path(path: str = Form(...)) -> Response:
    with db.session() as conn:
        current = [root.path for root in changewatch.extra_roots(conn)]
        remaining = [item for item in current if item != path]
        config.set_setting(conn, "watch_paths", remaining)
    return _redirect("/changes", notice=f"Stopped watching {path}.")


# --------------------------------------------------------------------------
# File checker
# --------------------------------------------------------------------------


@router.get("/file-check", response_class=HTMLResponse)
def file_check_page(request: Request, job: int | None = None) -> HTMLResponse:
    with db.session() as conn:
        limit = int(config.get_setting(conn, "rows_per_page", 20))
        rows = filecheck.recent_checks(conn, limit=max(5, min(50, limit)))
        active = jobs.get_job(conn, job) if job else None
        if active is None:
            active = conn.execute(
                "SELECT * FROM jobs WHERE kind = 'filecheck' AND state IN"
                " ('queued','running','cancel_requested') ORDER BY id DESC LIMIT 1"
            ).fetchone()
        max_mb = int(config.get_setting(conn, "scan_size_limit_mb", 64))
        vt_ready = bool(secrets.get_secret("virustotal_api_key"))
        mb_ready = bool(secrets.get_secret("abusech_auth_key"))
        selected = rows[0] if rows else None

    def present(path: str) -> bool:
        try:
            return Path(path).is_file()
        except OSError:
            return False

    return _render(
        request,
        "file_check.html",
        page="file-check",
        rows=rows,
        selected=selected,
        present={row["id"]: present(row["path"]) for row in rows},
        selected_present=present(selected["path"]) if selected else False,
        active=active,
        max_mb=max_mb,
        vt_ready=vt_ready,
        mb_ready=mb_ready,
    )


@router.post("/file-check")
def run_file_check(path: str = Form(...)) -> Response:
    candidate = str(path).strip().strip('"')
    expanded = os.path.expandvars(candidate)
    if not expanded or not Path(expanded).is_file():
        return _redirect("/file-check", error=f"Not a file: {expanded or '(empty)'}")
    job_id = jobs.queue_and_spawn("filecheck", {"path": expanded})
    return _redirect(f"/file-check?job={job_id}", notice="Checking file... Please wait.")


@router.post("/file-check/upload")
async def upload_and_check(file: UploadFile = File(...)) -> Response:
    """Analyse a dragged-in file via a transient copy.

    The browser cannot reveal a local path, so the file is written to the app's
    own cache directory, analysed, and deleted immediately afterwards.
    """
    name = Path(file.filename or "upload.bin").name
    safe = "".join(char for char in name if char.isalnum() or char in "._- ").strip() or "upload.bin"
    uploads = config.PATHS.cache_dir / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)

    with db.session() as conn:
        limit_mb = int(config.get_setting(conn, "scan_size_limit_mb", 64))
    limit = max(1, limit_mb) * 1024 * 1024
    destination = uploads / f"{uuid4().hex}_{safe}"
    written = 0
    try:
        with destination.open("wb") as handle:
            while chunk := await file.read(1024 * 1024):
                written += len(chunk)
                if written > limit:
                    handle.close()
                    destination.unlink(missing_ok=True)
                    return _redirect(
                        "/file-check",
                        error=f"File is larger than the {limit_mb} MB limit.",
                    )
                handle.write(chunk)
    finally:
        await file.close()

    job_id = jobs.queue_and_spawn("filecheck", {"path": str(destination), "temporary": True})
    return _redirect(f"/file-check?job={job_id}", notice=f"Checking {safe}...")


# --------------------------------------------------------------------------
# Threat scan
# --------------------------------------------------------------------------


@router.get("/yara-rules", response_class=HTMLResponse)
def yara_rules_page(
    request: Request,
    q: str | None = None,
    matched: int = 0,
    page: int = 1,
) -> HTMLResponse:
    per_page = 100
    with db.session() as conn:
        settings = config.all_settings(conn)
        pack = yaraforge.installed_pack(
            conn,
            rules_dir=config.PATHS.rules_dir,
            package=str(settings.get("yara_package") or "core"),
        )
        total = yaraforge.rule_count(conn, query=q, only_matched=bool(matched))
        pages = max(1, (total + per_page - 1) // per_page)
        page = min(max(1, page), pages)
        rows = yaraforge.rule_rows(
            conn,
            query=q,
            only_matched=bool(matched),
            limit=per_page,
            offset=(page - 1) * per_page,
        )
        matched_count = yaraforge.rule_count(conn, only_matched=True)
        yara_attack = {
            row["name"]: attack.for_yara_tags(row["tags"]) for row in rows
        }
    return _render(
        request,
        "yara_rules.html",
        page="yara-rules",
        rows=rows,
        total=total,
        query=q or "",
        only_matched=bool(matched),
        current_page=page,
        pages=pages,
        pack=pack,
        matched_count=matched_count,
        yara_attack=yara_attack,
        ai_ready=assistant.configured(settings),
    )


@router.get("/threat-scan", response_class=HTMLResponse)
def threat_scan_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        counts = indicator_store.counts(conn)
        total_indicators = sum(counts.values())
        pack = yaraforge.installed_pack(
            conn,
            rules_dir=config.PATHS.rules_dir,
            package=str(settings.get("yara_package") or "core"),
        )
        rule_rows = yaraforge.rule_rows(conn, limit=200)
        feeds = list(conn.execute("SELECT * FROM sources ORDER BY name"))
        runs = threatscan.recent_runs(conn, limit=8)
        active = jobs.active_job(conn, "threatscan")
        qstats = quarantine.stats(conn)
        entries = quarantine.list_entries(conn, limit=20)
        dns_total = conn.execute("SELECT COUNT(*) FROM dns_history").fetchone()[0]
        matched_rules = sum(1 for row in rule_rows if row["matches"])
        intel = _intel_status(conn)
    return _render(
        request,
        "threat_scan.html",
        page="threat-scan",
        settings=settings,
        counts=counts,
        total_indicators=total_indicators,
        pack=pack,
        rule_rows=rule_rows,
        matched_rules=matched_rules,
        feeds=feeds,
        runs=runs,
        active=active,
        qstats=qstats,
        entries=entries,
        dns_total=dns_total,
        yara_ready=pack.installed,
        intel=intel,
        driver_db=loldrivers.stats(config.PATHS),
    )


def _intel_status(conn) -> dict[str, Any]:
    """Indicator count and freshness, with the age that the UI displays."""
    counts = indicator_store.counts(conn)
    total = sum(counts.values())
    per_source = {
        row["source"]: int(row["n"])
        for row in conn.execute("SELECT source, COUNT(*) AS n FROM indicators GROUP BY source")
    }
    return {
        "total": total,
        "counts": counts,
        # URLs are matched through their derived domain, so they are not a
        # separate matching surface.
        "matchable": total - counts.get("url", 0),
        "per_source": per_source,
        **feedhealth.summary(conn),
    }


@router.post("/threat-scan/scan")
def start_threat_scan(
    mode: str = Form("quick"),
    memory: str | None = Form(None),
    elevated: str | None = Form(None),
) -> Response:
    chosen = mode if mode in {"quick", "full"} else "quick"
    job_id = jobs.queue_and_spawn(
        "threatscan",
        {"mode": chosen, "memory": bool(memory)},
        elevated=bool(elevated),
    )
    suffix = " (a UAC prompt will appear)" if elevated else ""
    return _redirect(
        f"/threat-scan?job={job_id}",
        notice=f"{chosen.title()} scan started{suffix}. Results appear under Findings.",
    )


@router.get("/threat-scan/runs/{run_id}", response_class=HTMLResponse)
def scan_run_page(request: Request, run_id: int) -> Response:
    with db.session() as conn:
        run = conn.execute("SELECT * FROM scan_runs WHERE id = ?", (run_id,)).fetchone()
        if run is None:
            return PlainTextResponse("Scan run not found", status_code=404)
        rows = list(
            conn.execute(
                "SELECT * FROM scan_observations WHERE scan_id = ?"
                " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1"
                " WHEN 'low' THEN 2 ELSE 3 END, rowid DESC",
                (run_id,),
            )
        )
        known = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE module = 'threatscan'"
            " AND status NOT IN ('resolved','false_positive')"
        ).fetchone()[0]
        hit_count = conn.execute(
            "SELECT COUNT(*) FROM scan_file_hits WHERE scan_id=?", (run_id,)
        ).fetchone()[0]
        hits = list(
            conn.execute(
                "SELECT path, sha256, yara_hits, scanned_at FROM scan_file_hits WHERE scan_id=?"
                " ORDER BY yara_hits DESC, path LIMIT 25",
                (run_id,),
            )
        )
    try:
        notes = json.loads(run["notes"] or "[]")
        unavailable = json.loads(run["unavailable"] or "[]")
    except ValueError:
        notes, unavailable = [], []

    return _render(
        request,
        "scan_run.html",
        page="threat-scan",
        run=run,
        notes=notes,
        unavailable=unavailable,
        findings=rows,
        known_findings=known,
        hits=hits,
        hit_count=hit_count,
        complete=run["state"] == "done" and run["expected_findings"] == len(rows),
    )


@router.post("/threat-scan/rules")
def toggle_yara_rule(name: str = Form(...), enable: str = Form(...)) -> Response:
    with db.session() as conn:
        changed = yaraforge.set_rule_enabled(conn, name, enable == "1")
    if not changed:
        return _redirect("/threat-scan", error=f"No such rule: {name}")
    return _redirect("/threat-scan", notice=f"Rule {'enabled' if enable == '1' else 'muted'}: {name}")


@router.post("/threat-scan/rules/enable-all")
def enable_all_yara_rules() -> Response:
    with db.session() as conn:
        yaraforge.enable_all(conn)
    return _redirect("/threat-scan", notice="All YARA rules enabled.")


# --------------------------------------------------------------------------
# Quarantine
# --------------------------------------------------------------------------


@router.post("/quarantine")
def quarantine_now(
    path: str = Form(...),
    next_page: str = Form("/file-check", alias="next"),
    reason: str = Form(""),
) -> Response:
    target = next_page if next_page in {"/file-check", "/findings", "/threat-scan"} else "/file-check"
    try:
        with db.session() as conn:
            quarantine.quarantine_file(conn, os.path.expandvars(path), reason=reason)
    except (OSError, ValueError, RuntimeError) as exc:
        return _redirect(target, error=f"Quarantine failed: {exc}")
    return _redirect(target, notice="File quarantined. Restore it any time from the audit log.")


@router.post("/quarantine/{quarantine_id}/restore")
def restore_quarantine(quarantine_id: int, next_page: str = Form("/threat-scan", alias="next")) -> Response:
    target = next_page if next_page in {"/threat-scan", "/audit"} else "/threat-scan"
    try:
        with db.session() as conn:
            restored = quarantine.restore(conn, quarantine_id)
    except (OSError, ValueError, RuntimeError) as exc:
        return _redirect(target, error=f"Restore failed: {exc}")
    return _redirect(target, notice=f"Restored to {restored}.")


# --------------------------------------------------------------------------
# Home network
# --------------------------------------------------------------------------


@router.get("/network", response_class=HTMLResponse)
def network_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        settings = config.all_settings(conn)
        local = network.detect_subnet(settings)
        error = network.validate_target(local.network) if local else None
        devices = network.list_devices(conn=conn)
        stats = network.stats(conn)
        vendors_ready = bool(network.load_oui(config.PATHS))
        active = jobs.active_job(conn, "network")
        recent_endpoints = list(
            conn.execute(
                "SELECT * FROM net_endpoints ORDER BY first_seen DESC, last_seen DESC LIMIT 15"
            )
        )
    return _render(
        request,
        "network.html",
        page="network",
        local=local,
        target_error=error,
        devices=devices,
        stats=stats,
        vendors_ready=vendors_ready,
        active=active,
        endpoints=recent_endpoints,
        ports=list(network.COMMON_PORTS),
    )


@router.post("/network/scan")
def start_network_scan(confirm: str | None = Form(None), subnet: str | None = Form(None)) -> Response:
    if not confirm:
        return _redirect(
            "/network",
            error="Tick the confirmation box first: the scanner only touches your own LAN.",
        )
    job_id = jobs.queue_and_spawn("network", {"confirm": True, "subnet": (subnet or "").strip()})
    return _redirect(f"/network?job={job_id}", notice="Network scan started.")


@router.post("/network/vendor-data")
def update_vendor_data() -> Response:
    with db.session() as conn:
        ctx = _collector_context(conn)
        try:
            count = network.update_vendor_data(ctx)
        except Exception as exc:  # noqa: BLE001 - download can fail in many ways
            return _redirect("/network", error=f"Vendor data download failed: {exc}")
    return _redirect("/network", notice=f"Vendor table updated ({count} prefixes).")


@router.post("/network/devices/{device_id}/trust")
def trust_device(
    device_id: int,
    trusted: str = Form(...),
    label: str | None = Form(None),
) -> Response:
    with db.session() as conn:
        changed = network.set_trusted(
            conn, device_id, trusted=trusted == "1", label=(label or "").strip() or None
        )
    if not changed:
        return _redirect("/network", error="Device not found.")
    return _redirect("/network", notice="Device updated.")


@router.post("/network/devices/{device_id}/delete")
def forget_device(device_id: int) -> Response:
    with db.session() as conn:
        changed = network.delete_device(conn, device_id)
    if not changed:
        return _redirect("/network", error="Device not found.")
    return _redirect("/network", notice="Device removed from the inventory.")


# --------------------------------------------------------------------------
# Listening ports on this PC
# --------------------------------------------------------------------------


@router.get("/listeners", response_class=HTMLResponse)
def listeners_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        rows = listeners.rows(conn)
        stats = listeners.stats(conn)
        active = jobs.active_job(conn, "listeners")
        last_run = audits.last_collection(conn, "listeners")
    return _render(
        request,
        "listeners.html",
        page="listeners",
        rows=rows,
        stats=stats,
        active=active,
        last_run=last_run,
    )


# --------------------------------------------------------------------------
# Installed software with updates available
# --------------------------------------------------------------------------


@router.get("/software", response_class=HTMLResponse)
def software_page(
    request: Request,
    q: str | None = None,
    needs_update: int = 0,
    unknown: int = 0,
) -> HTMLResponse:
    apps = software.installed_apps()
    with db.session() as conn:
        update_rows = software.rows(conn)
        stats = software.stats(conn)
        active = jobs.active_job(conn, "software")
        update_active = jobs.active_job(conn, "software_update")
        uninstall_active = jobs.active_job(conn, "software_uninstall")
        updates = software_update.recent(conn)
        uninstalls = software_uninstall.recent(conn)
        settings = config.all_settings(conn)
    inventory = software.build_inventory(apps, update_rows)
    counts = {
        "installed": sum(1 for row in inventory if row["origin"] == "arp"),
        "updates": sum(1 for row in inventory if row["update"] is not None),
        "current": sum(1 for row in inventory if row["status"] == "current"),
        "unknown": sum(1 for row in inventory if row["status"] == "unknown"),
    }
    rows = software.filter_inventory(
        inventory,
        query=q,
        needs_update=bool(needs_update),
        only_unknown=bool(unknown),
    )
    return _render(
        request,
        "software.html",
        page="software",
        rows=rows,
        counts=counts,
        stats=stats,
        active=active,
        update_active=update_active,
        uninstall_active=uninstall_active,
        updates=updates,
        uninstalls=uninstalls,
        query=q or "",
        needs_update=bool(needs_update),
        only_unknown=bool(unknown),
        ai_ready=assistant.configured(settings),
    )


# --------------------------------------------------------------------------
# The old inventory URL is kept as an alias for bookmarks
# --------------------------------------------------------------------------


@router.get("/software/installed")
def installed_software_page(q: str | None = None) -> Response:
    target = "/software" + (f"?q={quote(q)}" if q else "")
    return RedirectResponse(target, status_code=307)


# --------------------------------------------------------------------------
# User-requested software updates
# --------------------------------------------------------------------------


@router.post("/software/update")
def update_software(package_id: str = Form(...)) -> Response:
    with db.session() as conn:
        row = conn.execute(
            "SELECT name FROM software WHERE package_id = ?", (package_id,)
        ).fetchone()
        if row is None:
            return _redirect("/software", error="That package is no longer in the update list.")
        if jobs.active_job(conn, "software_update") is not None:
            return _redirect("/software", error="A software update is already running.")
        if jobs.active_job(conn, "software_uninstall") is not None:
            return _redirect("/software", error="An uninstall is already running.")
    jobs.queue_and_spawn("software_update", {"package_ids": [package_id]})
    return _redirect(
        "/software",
        notice=(
            f"Updating {row['name']} with winget. The inventory refreshes when it finishes; "
            "some installers may ask for administrator approval themselves."
        ),
    )


@router.post("/software/update-all")
def update_all_software(confirm: str | None = Form(None)) -> Response:
    if confirm != "1":
        return _redirect("/software", error="Tick the confirmation box first.")
    with db.session() as conn:
        if jobs.active_job(conn, "software_update") is not None:
            return _redirect("/software", error="A software update is already running.")
        if jobs.active_job(conn, "software_uninstall") is not None:
            return _redirect("/software", error="An uninstall is already running.")
        package_ids = [row["package_id"] for row in software.rows(conn)]
    if not package_ids:
        return _redirect("/software", notice="Nothing to update.")
    jobs.queue_and_spawn("software_update", {"package_ids": package_ids})
    return _redirect(
        "/software",
        notice=(
            f"Updating {len(package_ids)} package(s) with winget, one at a time. "
            "The inventory refreshes when the batch finishes."
        ),
    )


# --------------------------------------------------------------------------
# User-requested software uninstalls
# --------------------------------------------------------------------------


@router.post("/software/uninstall")
def uninstall_software(
    name: str = Form(...),
    package_id: str = Form(""),
    confirm: str | None = Form(None),
) -> Response:
    if confirm != "1":
        return _redirect("/software", error="Confirm the uninstall first.")
    target = next(
        (
            app
            for app in software.installed_apps()
            if software.normalize_name(app["name"]) == software.normalize_name(name)
        ),
        None,
    )
    if target is None:
        return _redirect("/software", error="That application is no longer installed.")
    with db.session() as conn:
        if jobs.active_job(conn, "software_uninstall") is not None:
            return _redirect("/software", error="An uninstall is already running.")
        if jobs.active_job(conn, "software_update") is not None:
            return _redirect("/software", error="A software update is already running.")
        if package_id:
            known = conn.execute(
                "SELECT 1 FROM software WHERE package_id = ?", (package_id,)
            ).fetchone()
            if known is None:
                package_id = ""
    jobs.queue_and_spawn(
        "software_uninstall",
        {"name": target["name"], "package_id": package_id},
    )
    return _redirect(
        "/software",
        notice=(
            f"Uninstalling {target['name']} with winget. This removes the program and its "
            "files; some uninstallers may ask for administrator approval themselves."
        ),
    )


# --------------------------------------------------------------------------
# World map of public connections
# --------------------------------------------------------------------------


@router.get("/map", response_class=HTMLResponse)
def map_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        enabled = bool(config.get_setting(conn, "enable_geoip", True))
        view = connections.map_view(conn, enabled=enabled)
        rows = connections.recent(conn)
        stats = connections.stats(conn)
        geo = geoip.load_status(conn)
        active = jobs.active_job(conn, "connections")
        geo_active = jobs.active_job(conn, "geo_update")
        otx_active = jobs.active_job(conn, "otx_peers")
        peer_ips = [str(row["remote_ip"]) for row in rows]
        peer_domains = domains.domains_for_ips(conn, peer_ips)
        peer_otx = lookups.decorate(lookups.for_values(conn, "ip", peer_ips))
        otx_known = lookups.known_peers(conn)
        otx_checked = conn.execute(
            "SELECT COUNT(*) FROM intel_lookups WHERE kind = 'ip' AND source = 'otx'"
        ).fetchone()[0]
    return _render(
        request,
        "map.html",
        page="map",
        view=view,
        rows=rows,
        stats=stats,
        geo=geo,
        geo_enabled=enabled,
        active=active,
        geo_active=geo_active,
        otx_active=otx_active,
        otx_ready=bool(secrets.get_secret("otx_api_key")),
        otx_known=otx_known,
        otx_checked=otx_checked,
        peer_domains=peer_domains,
        peer_otx=peer_otx,
        attribution=geoip.ATTRIBUTION,
    )


# --------------------------------------------------------------------------
# Observed domains
# --------------------------------------------------------------------------


@router.get("/domains/update/status")
def domain_update_status() -> Response:
    with db.session() as conn:
        active = jobs.active_job(conn, "domain_update")
    return Response(status_code=204, headers={"HX-Refresh": "true"} if active is None else None)


@router.get("/domains/requests", response_class=HTMLResponse)
def domain_requests(request: Request, name: str, offset: int = 0) -> HTMLResponse:
    offset = max(0, min(offset, 2**31 - 1))
    with db.session() as conn:
        events = domains.request_history(conn, name, offset)
    return _render(
        request, "domain_requests.html", page="domains", name=name,
        events=events[:50], more=len(events) > 50, offset=offset,
    )


@router.get("/domains", response_class=HTMLResponse)
def domains_page(
    request: Request,
    days: int = 7,
    q: str | None = None,
) -> HTMLResponse:
    window = days if days in {0, 1, 7, 30} else 7
    with db.session() as conn:
        rows = domains.observed(conn, days=window, query=q)
        stats = domains.stats(conn)
        update = conn.execute(
            "SELECT state, message, error, finished_at FROM jobs"
            " WHERE kind='domain_update' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        otx_active = jobs.active_job(conn, "otx_domains")
        settings = config.all_settings(conn)
        vt_rows = domain_reputation.for_domains(conn, [row["name"] for row in rows])
    return _render(
        request,
        "domains.html",
        page="domains",
        update=update,
        updating=bool(update and update["state"] not in jobs.TERMINAL_STATES),
        rows=rows,
        stats=stats,
        days=window,
        query=q or "",
        otx_active=otx_active,
        otx_ready=bool(secrets.get_secret("otx_api_key")),
        vt=vt_rows,
        vt_ready=bool(secrets.get_secret("virustotal_api_key"))
        and bool(settings.get("enable_virustotal", True)),
        ai_ready=assistant.configured(settings),
    )


@router.post("/domains/reputation")
def check_domain_reputation(name: str = Form(...)) -> Response:
    value = " ".join(str(name or "").split())
    key = secrets.get_secret("virustotal_api_key")
    if not key:
        return _redirect("/domains", error="Add a VirusTotal API key in Settings first.")
    try:
        with db.session() as conn:
            result = domain_reputation.lookup(
                conn, value, virustotal.VirusTotal(key)
            )
    except ValueError:
        return _redirect("/domains", error="That is not a domain.")
    if result["status"] == "found":
        message = (
            f"VirusTotal: {result['positives']}/{result['total']} engines flag {value}."
        )
    elif result["status"] == "clean":
        message = f"VirusTotal: {result['summary']} for {value}."
    else:
        return _redirect(
            "/domains",
            error=f"VirusTotal lookup failed: {result.get('error') or result['status']}.",
        )
    return _redirect(f"/domains?q={quote(value)}", notice=message)


# --------------------------------------------------------------------------
# Local IOC watchlist
# --------------------------------------------------------------------------


@router.get("/watchlist", response_class=HTMLResponse)
def watchlist_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        rows = watchlist.rows(conn)
    return _render(request, "watchlist.html", page="watchlist", rows=rows)


@router.post("/watchlist/add")
def watchlist_add(
    kind: str = Form(...),
    value: str = Form(...),
    note: str = Form(""),
) -> Response:
    try:
        with db.session() as conn:
            watchlist.add(conn, kind, value, note)
    except ValueError as exc:
        return _redirect("/watchlist", error=str(exc))
    return _redirect("/watchlist", notice="Added to the local watchlist.")


@router.post("/watchlist/{watch_id}/delete")
def watchlist_delete(watch_id: int) -> Response:
    try:
        with db.session() as conn:
            removed = watchlist.remove(conn, watch_id)
    except (OSError, ValueError) as exc:
        return _redirect("/watchlist", error=str(exc))
    if not removed:
        return _redirect("/watchlist", error="That watchlist entry no longer exists.")
    return _redirect("/watchlist", notice="Removed from the local watchlist.")


# --------------------------------------------------------------------------
# Certificate stores
# --------------------------------------------------------------------------


@router.get("/certificates", response_class=HTMLResponse)
def certificates_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        rows = certificates.rows(conn)
        stats = certificates.stats(conn)
        active = jobs.active_job(conn, "certificates")
        settings = config.all_settings(conn)
    return _render(
        request,
        "certificates.html",
        page="certificates",
        rows=rows,
        stats=stats,
        active=active,
        ai_ready=assistant.configured(settings),
    )


# --------------------------------------------------------------------------
# Accounts
# --------------------------------------------------------------------------


@router.get("/accounts", response_class=HTMLResponse)
def accounts_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        emails = accounts.list_emails(conn)
        breaches = {
            row["address"]: accounts.breaches_for(conn, row["address"]) for row in emails
        }
        stats = accounts.stats(conn)
        hibp_ready = bool(secrets.get_secret("hibp_api_key"))
        active = jobs.active_job(conn, "accounts")
    return _render(
        request,
        "accounts.html",
        page="accounts",
        emails=emails,
        breaches=breaches,
        stats=stats,
        hibp_ready=hibp_ready,
        active=active,
    )


@router.post("/accounts/emails")
def add_email(address: str = Form(...)) -> Response:
    try:
        with db.session() as conn:
            created = accounts.add_email(conn, address)
    except ValueError as exc:
        return _redirect("/accounts", error=str(exc))
    if not created:
        return _redirect("/accounts", error="That address is already in the list.")
    return _redirect("/accounts", notice="Address added.")


@router.post("/accounts/emails/delete")
def delete_email(address: str = Form(...)) -> Response:
    with db.session() as conn:
        accounts.remove_email(conn, address)
    return _redirect("/accounts", notice="Address removed.")


@router.post("/accounts/check")
def check_breaches() -> Response:
    job_id = jobs.queue_and_spawn("accounts")
    return _redirect(f"/accounts?job={job_id}", notice="Checking breaches...")


@router.post("/accounts/password")
def check_password(password: str = Form("")) -> Response:
    """Synchronous k-anonymity check. The password is used and dropped."""
    if not password:
        return _redirect("/accounts", error="Enter a password to check.")
    count, error = accounts.check_password(password)
    del password
    if error:
        return _redirect("/accounts", error=f"Password check failed: {error}")
    if count:
        return _redirect(
            "/accounts",
            notice=(
                f"That password appears in {count:,} known breaches. Change it wherever you use it."
            ),
        )
    return _redirect("/accounts", notice="That password was not found in any known breach.")


@router.post("/accounts/csv")
async def audit_password_csv(file: UploadFile = File(...), check_pwned: str | None = Form(None)) -> Response:
    """Analyse an exported password CSV in memory; nothing is stored."""
    data = await file.read()
    await file.close()
    if len(data) > 20 * 1024 * 1024:
        return _redirect("/accounts", error="That file is larger than 20 MB.")
    try:
        summary = accounts.analyze_csv(data, check_pwned=bool(check_pwned))
    except Exception as exc:  # noqa: BLE001 - never let a bad file crash the page
        return _redirect("/accounts", error=f"Could not read that CSV: {exc}")
    finally:
        del data

    if "error" in summary:
        return _redirect("/accounts", error=summary["error"])

    message = (
        f"{summary['rows']} password(s): {summary['unique']} unique, "
        f"{summary['reused_passwords']} reused across {summary['accounts_sharing']} accounts."
    )
    if summary["checked_pwned"]:
        message += (
            f" {summary['found_in_breaches']} of {summary['checked_pwned']} checked appear in breaches."
        )
    message += " Delete the CSV now; nothing was stored."
    return _redirect("/accounts", notice=message)


# --------------------------------------------------------------------------
# Event logs and forensics
# --------------------------------------------------------------------------


@router.get("/event-logs", response_class=HTMLResponse)
def event_logs_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        stats = forensics.stats(conn)
        rules = eventlog.RULES
        recent = [
            row
            for row in findings_engine.list_findings(conn, module="eventlog", limit=20)
            if row["status"] != "resolved"
        ]
        artifact_rows = list(
            conn.execute(
                "SELECT * FROM execution_artifacts ORDER BY last_seen DESC, path LIMIT 40"
            )
        )
        usb_rows = list(conn.execute("SELECT * FROM usb_devices ORDER BY last_seen DESC LIMIT 20"))
        active = jobs.active_job(conn, "eventlog")
        forensics_job = conn.execute(
            "SELECT * FROM jobs WHERE kind = 'forensics' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        forensics_active = (
            forensics_job
            if forensics_job and forensics_job["state"] in {"queued", "running", "cancel_requested"}
            else None
        )
        sysmon = eventlog.sysmon_info(conn)
        settings = config.all_settings(conn)
    return _render(
        request,
        "event_logs.html",
        page="event-logs",
        stats=stats,
        rules=rules,
        recent=recent,
        artifacts=artifact_rows,
        usb=usb_rows,
        active=active,
        forensics_job=forensics_job,
        forensics_active=forensics_active,
        sysmon=sysmon,
        ai_ready=assistant.configured(settings),
    )


@router.post("/event-logs/scan")
def run_event_log_scan() -> Response:
    job_id = jobs.queue_and_spawn("eventlog")
    return _redirect(f"/event-logs?job={job_id}", notice="Reading event logs...")


@router.post("/event-logs/forensics")
def run_forensics(amcache: str | None = Form(None)) -> Response:
    job_id = jobs.queue_and_spawn("forensics", {"amcache": amcache is not None})
    return _redirect(f"/event-logs?job={job_id}", notice="Collecting execution history...")


# --------------------------------------------------------------------------
# CIS benchmark
# --------------------------------------------------------------------------


@router.get("/cis", response_class=HTMLResponse)
def cis_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        summary = cis.summary(conn)
        sections = cis.sections(conn)
        history = cis.history(conn, limit=30)
        spark = charts.sparkline([row["score"] for row in history], width=520, height=120)
        active = jobs.active_job(conn, "cis")
    unread = {
        "audit": sum(
            1
            for section, rows in sections
            if section.startswith("6.")
            for row in rows
            if row["status"] == cis.UNKNOWN
        ),
        "browser": sum(
            1
            for section, rows in sections
            if section.startswith("7.")
            for row in rows
            if row["status"] == cis.UNKNOWN
        ),
    }
    unread["other"] = max(0, summary["unknown"] - unread["audit"] - unread["browser"])
    parts = []
    if unread["audit"]:
        parts.append(
            f"{unread['audit']} audit-policy check"
            f"{'' if unread['audit'] == 1 else 's'} could not be read without an elevated run"
        )
    if unread["browser"]:
        parts.append(
            f"{unread['browser']} browser polic"
            f"{'y is' if unread['browser'] == 1 else 'ies are'} not set"
            " (the default may already be safe)"
        )
    if unread["other"]:
        parts.append(
            f"{unread['other']} other check"
            f"{'' if unread['other'] == 1 else 's'} could not be read"
        )
    unread["detail"] = "; ".join(parts)
    return _render(
        request,
        "cis.html",
        page="cis",
        summary=summary,
        sections=sections,
        active=active,
        controls=cis.CONTROLS_BY_ID,
        history=history,
        spark=spark,
        unread=unread,
    )


# --------------------------------------------------------------------------
# Glossary
# --------------------------------------------------------------------------


@router.get("/glossary", response_class=HTMLResponse)
def glossary_page(request: Request) -> HTMLResponse:
    from ..core import glossary

    groups: dict[str, list[tuple[str, str]]] = {}
    for term in sorted(glossary.TERMS, key=str.lower):
        groups.setdefault(term[0].upper(), []).append((term, glossary.TERMS[term]))
    return _render(request, "glossary.html", page="glossary", groups=sorted(groups.items()))


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------


@router.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request) -> HTMLResponse:
    with db.session() as conn:
        rows = report.list_reports(conn, limit=20)
    return _render(request, "reports.html", page="reports", rows=rows)


@router.post("/reports")
def create_report() -> Response:
    with db.session() as conn:
        try:
            path = report.generate(conn, config.PATHS)
        except Exception as exc:  # noqa: BLE001 - rendering must not 500 the app
            return _redirect("/reports", error=f"Report failed: {exc}")
        report_id = conn.execute("SELECT id FROM reports ORDER BY id DESC LIMIT 1").fetchone()["id"]
    return _redirect(f"/reports/{report_id}", notice=f"Report written to {path}")


@router.get("/reports/{report_id}", response_class=HTMLResponse)
def view_report(report_id: int) -> Response:
    with db.session() as conn:
        found = report.read_report(conn, report_id)
    if found is None:
        return PlainTextResponse("Report not found", status_code=404)
    _path, html = found
    return HTMLResponse(html)


# --------------------------------------------------------------------------
# Scheduling
# --------------------------------------------------------------------------


@router.post("/settings/schedule")
def toggle_schedule(enable: str = Form(...)) -> Response:
    from ..integration import taskscheduler

    try:
        with db.session() as conn:
            settings = config.all_settings(conn)
            if enable == "1":
                created, errors = taskscheduler.create_all(conn, settings)
                if errors:
                    return _redirect("/settings", error="; ".join(errors))
                actions.record_action(
                    conn,
                    kind="install_scheduled_tasks",
                    target="\\HomeThreatHunter\\",
                    detail={"tasks": created},
                    undo={"operation": "remove_scheduled_tasks"},
                )
                return _redirect("/settings", notice="Scheduled tasks installed.")
            removed, errors = taskscheduler.remove_all(conn, settings)
            if errors:
                return _redirect("/settings", error="; ".join(errors))
            actions.record_action(
                conn,
                kind="remove_scheduled_tasks",
                target="\\HomeThreatHunter\\",
                detail={"tasks": removed},
                undo={"operation": "install_scheduled_tasks"},
            )
    except OSError as exc:
        return _redirect("/settings", error=f"Could not update scheduled tasks: {exc}")
    return _redirect("/settings", notice="Scheduled tasks removed.")


@router.get("/settings/schedule/status", response_class=HTMLResponse)
def windows_task_status(request: Request) -> HTMLResponse:
    from ..integration import taskscheduler

    return _render(request, "task_status.html", tasks=taskscheduler.windows_status())


@router.post("/settings/schedule/task/toggle")
def toggle_background_task(
    kind: str = Form(...),
    enabled: str = Form(...),
) -> Response:
    from ..integration import taskscheduler

    want = enabled == "1"
    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            spec = taskscheduler.find_spec(kind, settings)
        except ValueError as exc:
            return _redirect("/settings", error=str(exc))
        active = kind in taskscheduler.installed_kinds(conn)
        if want == active:
            return _redirect("/settings", notice="No change.")
        ok, error = taskscheduler.set_enabled(conn, kind, want, settings)
        if not ok:
            return _redirect("/settings", error=error or "schtasks refused the change.")
        if want:
            actions.record_action(
                conn,
                kind="enable_background_task",
                target=spec.full_name,
                detail={"task": spec.name},
                undo={"operation": "disable_app_scheduled_task", "kind": kind},
            )
            notice = f"{spec.name} enabled. Windows will run it on its schedule."
        else:
            actions.record_action(
                conn,
                kind="disable_background_task",
                target=spec.full_name,
                detail={"task": spec.name},
                undo={"operation": "enable_app_scheduled_task", "kind": kind},
            )
            notice = f"{spec.name} disabled."
    return _redirect("/settings", notice=notice)


@router.post("/settings/schedule/task/save")
def save_background_schedule(
    kind: str = Form(...),
    time: str | None = Form(None),
    interval: str | None = Form(None),
    start: str | None = Form(None),
) -> Response:
    from ..integration import taskscheduler

    with db.session() as conn:
        settings = config.all_settings(conn)
        try:
            spec = taskscheduler.find_spec(kind, settings)
        except ValueError as exc:
            return _redirect("/settings", error=str(exc))

        if kind == "audit":
            if not taskscheduler.is_valid_time(time):
                return _redirect("/settings", error="Use a 24-hour time such as 02:30.")
            keys = ("schedule_audit_time",)
        elif kind == "threatscan":
            if not taskscheduler.is_valid_time(time):
                return _redirect("/settings", error="Use a 24-hour time such as 04:30.")
            keys = ("schedule_scan_time",)
        else:
            if not taskscheduler.is_valid_interval(interval):
                return _redirect("/settings", error="Pick an interval from the list.")
            if not taskscheduler.is_valid_time(start):
                return _redirect("/settings", error="Use a 24-hour start time such as 03:00.")
            keys = ("schedule_feed_hours", "schedule_feed_start")

        previous = {key: settings.get(key) for key in keys}
        active = kind in taskscheduler.installed_kinds(conn)
        repair = active and any(
            row["kind"] == kind and row["command"] != taskscheduler.build_command(spec)
            for row in taskscheduler.installed(conn)
        )
        updated, error = taskscheduler.update_schedule(
            conn,
            kind,
            settings,
            time=time,
            interval=int(interval) if interval else None,
            start=start,
        )
        if error:
            return _redirect("/settings", error=error)
        changed = False
        for key in keys:
            if updated.get(key) != settings.get(key):
                config.set_setting(conn, key, updated[key])
                changed = True
        if changed:
            actions.record_action(
                conn,
                kind="reschedule_background_task",
                target=spec.full_name,
                detail={"task": spec.name},
                undo={
                    "operation": "restore_app_schedule",
                    "kind": kind,
                    "previous": previous,
                },
            )
        elif repair:
            actions.record_action(
                conn, kind="repair_background_launcher", target=spec.full_name,
                detail={"schedule": spec.schedule_text}, undo={},
            )
    if changed and active:
        notice = f"{spec.name} rescheduled."
    elif repair:
        notice = f"{spec.name} launcher repaired. Check the next scheduled attempt here."
    elif changed:
        notice = f"{spec.name} schedule saved. Enable the task to apply it."
    else:
        notice = "The schedule was already set to that value."
    return _redirect("/settings", notice=notice)


# --------------------------------------------------------------------------
# (All phases are implemented; no placeholder routes remain.)
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# Internals
# --------------------------------------------------------------------------


def _parse_path_list(raw: str) -> list[str]:
    """Normalise a textarea of paths: one per line, deduplicated, expanded."""
    seen: list[str] = []
    for line in raw.splitlines():
        text = line.strip().strip('"')
        if not text:
            continue
        expanded = os.path.expandvars(text)
        if expanded not in seen:
            seen.append(expanded)
    return seen


def _collector_context(conn) -> object:
    """Minimal context for synchronous in-request actions (disable, undo)."""
    from ..core.models import CollectorContext

    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings=config.all_settings(conn),
        is_elevated=False,
        run_powershell=None,
        run_command=None,
    )
