"""Deterministic correlation of open findings into incidents.

Two findings belong to the same incident when they share a strong entity from
their evidence: a path, hash, IP, domain, URL, service, task or extension id.
No model is involved; the model can only explain the resulting cluster.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from typing import Any

from .. import config

SEVERITY_RANK = {"high": 4, "medium": 3, "low": 2, "info": 1}
STRONG_KEYS = {
    "path", "command", "file", "image", "driver", "key_path", "service", "task",
    "sha256", "sha1", "md5", "domain", "ip", "ipv4", "ipv6", "url",
    "extension", "extension_id", "folder", "registry_key", "target",
}
HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
URL_RE = re.compile(r"^https?://", re.I)
GENERIC = {"", "none", "unknown", "n/a", "null", "true", "false"}


def _scalars(value: Any):
    if isinstance(value, dict):
        for item in value.values():
            yield from _scalars(item)
    elif isinstance(value, list):
        for item in value:
            yield from _scalars(item)
    elif isinstance(value, (str, int, float)):
        text = str(value).strip()
        if text:
            yield text


def _entity(key: str, value: str) -> str | None:
    text = value.strip().strip('"').strip("'")
    if text.lower() in GENERIC or len(text) < 4:
        return None
    if HASH_RE.match(text):
        return f"hash:{text.lower()}"
    if URL_RE.match(text):
        host = text.split("/", 3)[2].split(":", 1)[0].lower()
        return f"host:{host}" if host else None
    try:
        address = ipaddress.ip_address(text)
        return f"ip:{address}"
    except ValueError:
        pass
    lowered = text.lower().rstrip("\\/")
    if DOMAIN_RE.match(lowered):
        return f"host:{lowered}"
    if "\\" in text or "/" in text:
        if len(text) > 300 or "\n" in text:
            return None
        if not re.match(r"^(?:[A-Za-z]:[\\/]|\\\\|%[A-Za-z_]+%[\\/]|\.{1,2}[\\/]|/)", text):
            return None
        normalized = os.path.normcase(text.replace("\\??\\", ""))
        base = normalized.replace("/", "\\").rsplit("\\", 1)[-1]
        if base in {
            "svchost.exe", "explorer.exe", "dllhost.exe", "conhost.exe",
            "rundll32.exe", "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
        }:
            return None
        system_path = (
            "\\windows\\system32\\" in normalized
            or "\\windows\\syswow64\\" in normalized
            or "%systemroot%\\system32\\" in normalized
        )
        if system_path and "\\drivers\\" not in normalized:
            return None
        return f"path:{normalized}"
    if key in {"service", "task", "extension", "extension_id"}:
        return f"{key}:{lowered}"
    return None


def _entities(row: Any) -> set[str]:
    out: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                lowered = str(key).lower()
                if lowered in STRONG_KEYS:
                    for scalar in _scalars(item):
                        entity = _entity(lowered, scalar)
                        if entity:
                            out.add(entity)
                else:
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, (str, int, float)):
            # A bare path/hash inside a list without a key can still correlate.
            entity = _entity("", str(value))
            if entity:
                out.add(entity)

    try:
        evidence = json.loads(row["evidence"] or "{}")
    except (TypeError, ValueError):
        return out
    walk(evidence)
    return out


class _Union:
    def __init__(self) -> None:
        self.parent: dict[int, int] = {}

    def find(self, item: int) -> int:
        self.parent.setdefault(item, item)
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: int, right: int) -> None:
        a, b = self.find(left), self.find(right)
        if a != b:
            self.parent[b] = a


def build(conn: Any, *, limit: int = 50) -> list[dict[str, Any]]:
    expected = {
        str(item) for item in (config.get_setting(conn, "incident_expected_entities", []) or [])
    }
    rows = list(
        conn.execute(
            "SELECT * FROM findings WHERE status IN ('new', 'acknowledged')"
            " ORDER BY last_seen DESC, id DESC"
        )
    )
    if len(rows) < 2:
        return []
    entities = {int(row["id"]): _entities(row) for row in rows}
    owners: dict[str, list[int]] = {}
    for finding_id, keys in entities.items():
        for key in keys:
            owners.setdefault(key, []).append(finding_id)
    # A shared stock path/hash in hundreds of rows is a hub, not an incident.
    owners = {
        key: ids
        for key, ids in owners.items()
        if len(ids) <= 20 and key not in expected
    }
    union = _Union()
    for ids in owners.values():
        for other in ids[1:]:
            union.union(ids[0], other)

    groups: dict[int, list[Any]] = {}
    by_id = {int(row["id"]): row for row in rows}
    for finding_id in by_id:
        groups.setdefault(union.find(finding_id), []).append(by_id[finding_id])

    incidents: list[dict[str, Any]] = []
    for members in groups.values():
        if len(members) < 2:
            continue
        member_ids = {int(item["id"]) for item in members}
        shared = sorted(
            key for key, ids in owners.items() if len(member_ids.intersection(ids)) >= 2
        )
        if not any(not key.startswith("hash:") for key in shared):
            # A shared hash alone is usually the same stock binary in several
            # inventory rows, not a correlated incident.
            continue
        severity = max(
            (str(item["severity"]) for item in members),
            key=lambda level: SEVERITY_RANK.get(level, 0),
        )
        modules = sorted({str(item["module"]) for item in members})
        if severity in {"low", "info"} and len(modules) < 2:
            # Same-module inventory rows are already grouped by Triage; keep
            # Incidents for severity or cross-module correlation.
            continue
        members.sort(
            key=lambda item: (SEVERITY_RANK.get(str(item["severity"]), 0), str(item["last_seen"])),
            reverse=True,
        )
        latest = max(str(item["last_seen"] or "") for item in members)
        signature = ",".join(str(item) for item in sorted(member_ids))
        incidents.append(
            {
                "id": hashlib.sha1(signature.encode()).hexdigest()[:10],
                "severity": severity,
                "count": len(members),
                "title": members[0]["title"],
                "module": members[0]["module"],
                "modules": sorted({str(item["module"]) for item in members}),                "shared": shared[:8],
                "ids": sorted(member_ids),
                "id_text": ",".join(str(item) for item in sorted(member_ids)),
                "last_seen": latest,
                "members": members,
            }
        )
    incidents.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 0),
            item["count"],
            item["last_seen"],
        ),
        reverse=True,
    )
    return incidents[: max(1, limit)]
