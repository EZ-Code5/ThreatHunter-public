"""Browser extension inventory with permission-based risk scoring.

Only ``manifest.json`` (Chromium) and ``extensions.json`` (Firefox) are read.
Cookies, ``Login Data``, ``Local State`` and session tokens are never touched -
reading those is infostealer behaviour and out of scope for this project.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import LOC_EXTENSION, PersistenceEntry

_BROWSERS: tuple[tuple[str, str], ...] = (
    ("Chrome", "Google/Chrome/User Data"),
    ("Edge", "Microsoft/Edge/User Data"),
)

_ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}

# permission -> (points, human reason)
_PERMISSION_RISK: dict[str, tuple[int, str]] = {
    "cookies": (2, "can read cookies"),
    "webrequest": (2, "can intercept web requests"),
    "webrequestblocking": (2, "can intercept web requests"),
    "nativemessaging": (2, "can talk to native programs"),
    "debugger": (2, "can attach a debugger"),
    "tabs": (1, "can read tab metadata"),
    "history": (1, "can read browser history"),
    "management": (1, "can manage other extensions"),
    "downloads": (1, "can manage downloads"),
}


def risk_score(
    permissions: list[str],
    host_permissions: list[str],
    content_matches: list[str],
) -> tuple[int, list[str]]:
    """Score an extension's requested permissions. Pure function, unit tested."""
    score = 0
    reasons: list[str] = []
    lowered = {str(item).lower() for item in permissions}

    hosts = {str(item).lower() for item in host_permissions}
    matches = {str(item).lower() for item in content_matches}
    all_sites = bool(_ALL_SITES & (hosts | matches | lowered))
    if all_sites:
        score += 3
        reasons.append("access to all sites")

    for permission, (points, reason) in _PERMISSION_RISK.items():
        if permission in lowered:
            score += points
            if reason not in reasons:
                reasons.append(reason)

    if "scripting" in lowered and all_sites:
        score += 1
        reasons.append("can inject scripts anywhere")

    return score, reasons


def _read_json(path: Path) -> Any | None:
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _chromium_entries(browser: str, user_data: Path) -> list[PersistenceEntry]:
    entries: list[PersistenceEntry] = []
    try:
        profiles = [child for child in user_data.iterdir() if child.is_dir()]
    except OSError:
        return entries

    for profile in profiles:
        extensions_dir = profile / "Extensions"
        if not extensions_dir.is_dir():
            continue
        try:
            extension_dirs = [child for child in extensions_dir.iterdir() if child.is_dir()]
        except OSError:
            continue
        for extension_dir in extension_dirs:
            try:
                version_dirs = sorted(
                    (child for child in extension_dir.iterdir() if child.is_dir()),
                    key=lambda item: item.name,
                )
            except OSError:
                continue
            for version_dir in reversed(version_dirs):
                manifest = _read_json(version_dir / "manifest.json")
                if not isinstance(manifest, dict):
                    continue
                raw_name = str(manifest.get("name") or extension_dir.name)
                name = extension_dir.name if raw_name.startswith("__MSG_") else raw_name
                permissions = [str(item) for item in manifest.get("permissions") or []]
                hosts = [str(item) for item in manifest.get("host_permissions") or []]
                content_matches: list[str] = []
                for block in manifest.get("content_scripts") or []:
                    if isinstance(block, dict):
                        content_matches.extend(str(item) for item in block.get("matches") or [])
                score, reasons = risk_score(permissions, hosts, content_matches)
                entries.append(
                    PersistenceEntry(
                        location=LOC_EXTENSION,
                        key_path=str(profile),
                        name=name,
                        command=str(version_dir),
                        resolved_path=str(version_dir),
                        enabled=True,
                        raw={
                            "browser": browser,
                            "extension_id": extension_dir.name,
                            "version": str(manifest.get("version") or version_dir.name),
                            "profile": profile.name,
                            "permissions": permissions,
                            "host_permissions": hosts,
                            "content_matches": content_matches,
                            "risk_score": score,
                            "risk_reasons": reasons,
                        },
                    )
                )
                break  # newest version only
    return entries


def _firefox_entries(ctx: Any) -> list[PersistenceEntry]:
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return []
    profiles_dir = Path(appdata) / "Mozilla" / "Firefox" / "Profiles"
    try:
        profiles = [child for child in profiles_dir.iterdir() if child.is_dir()]
    except OSError:
        return []

    entries: list[PersistenceEntry] = []
    for profile in profiles:
        data = _read_json(profile / "extensions.json")
        if not isinstance(data, dict):
            continue
        for addon in data.get("addons") or []:
            if not isinstance(addon, dict):
                continue
            if addon.get("type") != "extension" or addon.get("active") is False:
                continue
            default_locale = addon.get("defaultLocale") or {}
            name = str(default_locale.get("name") or addon.get("id") or "unknown")
            permissions = [str(item) for item in addon.get("permissions") or []]
            hosts = [str(item) for item in addon.get("host_permissions") or []]
            content_matches = [str(item) for item in addon.get("content_scripts") or []]
            score, reasons = risk_score(permissions, hosts, content_matches)
            entries.append(
                PersistenceEntry(
                    location=LOC_EXTENSION,
                    key_path=str(profile),
                    name=name,
                    command=str(addon.get("rootURI") or addon.get("path") or ""),
                    resolved_path=None,
                    enabled=True,
                    raw={
                        "browser": "Firefox",
                        "extension_id": addon.get("id"),
                        "version": addon.get("version"),
                        "profile": profile.name,
                        "permissions": permissions,
                        "host_permissions": hosts,
                        "risk_score": score,
                        "risk_reasons": reasons,
                    },
                )
            )
    return entries


def enumerate_entries(ctx: Any) -> list[PersistenceEntry]:
    """Inventory installed and active extensions for Chrome, Edge and Firefox."""
    local_appdata = os.environ.get("LOCALAPPDATA")
    entries: list[PersistenceEntry] = []

    if local_appdata:
        base = Path(local_appdata)
        for browser, relative in _BROWSERS:
            user_data = base / Path(relative)
            if not user_data.is_dir():
                continue
            try:
                entries.extend(_chromium_entries(browser, user_data))
            except Exception as exc:  # noqa: BLE001 - one browser must not break the scan
                ctx.note(f"{browser} extensions failed: {type(exc).__name__}: {exc}")

    try:
        entries.extend(_firefox_entries(ctx))
    except Exception as exc:  # noqa: BLE001
        ctx.note(f"Firefox extensions failed: {type(exc).__name__}: {exc}")

    return entries
