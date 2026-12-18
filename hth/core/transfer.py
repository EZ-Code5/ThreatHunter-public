"""Portable settings/allow-list/triage bundle.

The bundle is deliberately human-readable JSON and contains no Credential
Manager secrets. Merge and replace both apply human triage decisions only
to findings that already exist on this machine.
"""

from __future__ import annotations

import json
from typing import Any

from .. import __version__, config
from .findings import set_status, utcnow

BUNDLE_FORMAT = "home-threat-hunter-bundle"
BUNDLE_VERSION = 2
MAX_IMPORT_BYTES = 2 * 1024 * 1024


def export_bundle(conn: Any) -> dict[str, Any]:
    settings: dict[str, Any] = {}
    for row in conn.execute("SELECT key, value FROM settings"):
        try:
            settings[str(row["key"])] = json.loads(row["value"])
        except (TypeError, ValueError):
            settings[str(row["key"])] = row["value"]

    allowlist_rows = [
        {
            "kind": str(row["kind"]),
            "value": str(row["value"]),
            "reason": str(row["reason"] or ""),
        }
        for row in conn.execute("SELECT kind, value, reason FROM allowlist ORDER BY kind, value")
    ]
    triage = [
        {
            "dedupe_key": str(row["dedupe_key"]),
            "title": str(row["title"]),
            "status": str(row["status"]),
        }
        for row in conn.execute(
            "SELECT dedupe_key, title, status FROM findings"
            " WHERE auto_resolved = 0 AND (status IN ('acknowledged', 'false_positive')"
            " OR (status = 'resolved' AND decision_at IS NOT NULL)) ORDER BY id"
        )
    ]
    watchlist_rows = [
        {
            "kind": str(row["kind"]),
            "value": str(row["value"]),
            "note": str(row["note"] or ""),
        }
        for row in conn.execute("SELECT kind, value, note FROM watchlist ORDER BY kind, value")
    ]
    return {
        "format": BUNDLE_FORMAT,
        "bundle_version": BUNDLE_VERSION,
        "app_version": __version__,
        "exported_at": utcnow(),
        "settings": settings,
        "allowlist": allowlist_rows,
        "triage": triage,
        "watchlist": watchlist_rows,
    }


def import_bundle(
    conn: Any, payload: dict[str, Any], *, replace: bool = False
) -> dict[str, int]:
    if not isinstance(payload, dict) or payload.get("format") != BUNDLE_FORMAT:
        raise ValueError("not a Home Threat Hunter bundle")
    try:
        version = int(payload.get("bundle_version") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid bundle version") from exc
    if version < 1 or version > BUNDLE_VERSION:
        raise ValueError(f"unsupported bundle version: {version}")

    from . import allowlist, scanstate, watchlist

    if replace:
        if conn.execute(
            "SELECT 1 FROM watchlist WHERE kind IN ('hash','path') UNION ALL"
            " SELECT 1 FROM allowlist WHERE kind IN ('hash','path','rule') LIMIT 1"
        ).fetchone():
            scanstate.bump(conn)
        conn.execute("DELETE FROM settings")
        conn.execute("DELETE FROM allowlist")
        conn.execute("DELETE FROM watchlist")

    settings = payload.get("settings")
    if settings is not None and not isinstance(settings, dict):
        raise ValueError("settings must be an object")
    settings_count = 0
    for key, value in (settings or {}).items():
        if key in config.DEFAULT_SETTINGS:
            config.set_setting(conn, str(key), value)
            settings_count += 1

    entries = payload.get("allowlist") or []
    if not isinstance(entries, list):
        raise ValueError("allowlist must be a list")
    allow_count = 0
    for item in entries:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        value = str(item.get("value") or "")
        if not kind or not value:
            continue
        try:
            allowlist.add(conn, kind, value, str(item.get("reason") or ""))
        except ValueError:
            continue
        allow_count += 1

    watch_entries = payload.get("watchlist") or []
    if not isinstance(watch_entries, list):
        raise ValueError("watchlist must be a list")
    watch_count = 0
    for item in watch_entries:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "")
        value = str(item.get("value") or "")
        if not kind or not value:
            continue
        try:
            watchlist.add(conn, kind, value, str(item.get("note") or ""))
        except ValueError:
            continue
        watch_count += 1

    decisions = payload.get("triage") or []
    if not isinstance(decisions, list):
        raise ValueError("triage must be a list")
    triage_count = 0
    skipped = 0
    valid = {"acknowledged", "false_positive", "resolved"}
    for item in decisions:
        if not isinstance(item, dict):
            continue
        key = str(item.get("dedupe_key") or "")
        status = str(item.get("status") or "")
        if not key or status not in valid:
            continue
        if version == 1 and status == "resolved":
            # v1 exported automatic and human closures without distinguishing them.
            skipped += 1
            continue
        row = conn.execute("SELECT id FROM findings WHERE dedupe_key = ?", (key,)).fetchone()
        if row is not None and set_status(conn, row["id"], status):
            triage_count += 1

    return {
        "settings": settings_count,
        "allowlist": allow_count,
        "watchlist": watch_count,
        "triage": triage_count,
        **({"skipped_resolutions": skipped} if skipped else {}),
    }
