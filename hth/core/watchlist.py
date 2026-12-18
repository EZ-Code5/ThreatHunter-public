"""Operator-maintained local indicators ("my watchlist").

Unlike feed indicators, these never expire and never leave the machine. They are
deliberately separate from the ``indicators`` table: a watchlist entry has a
human note and supports absolute paths, which the feed schema does not.

Matching is read-only in worker threads. ``record_hit`` is called on the main
thread when a finding is built, so the page can show a last-seen date.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import scanstate
from .findings import make_dedupe_key, utcnow
from .models import RawFinding

MODULE = "watchlist"
KINDS = ("hash", "domain", "ip", "path")
_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")


def normalize(kind: str, value: str) -> str | None:
    """Canonical form for a watchlist value, or ``None`` if invalid."""
    text = str(value or "").strip()
    if not text:
        return None
    if kind == "hash":
        lowered = text.lower()
        return lowered if _HASH_RE.match(lowered) else None
    if kind == "domain":
        from ..intel.indicators import normalize_value

        return normalize_value("domain", text)
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return None
    if kind == "path":
        expanded = os.path.expandvars(os.path.expanduser(text))
        if not expanded.strip():
            return None
        return os.path.normpath(expanded)
    return None


def add(conn: Any, kind: str, value: str, note: str = "") -> int:
    if kind not in KINDS:
        raise ValueError(f"unknown watchlist kind: {kind}")
    canonical = normalize(kind, value)
    if canonical is None:
        raise ValueError(f"not a valid {kind}: {value}")
    if kind in {"hash", "path"} and not conn.execute(
        "SELECT 1 FROM watchlist WHERE kind = ? AND value = ?", (kind, canonical)
    ).fetchone():
        scanstate.bump(conn)
    conn.execute(
        "INSERT INTO watchlist (kind, value, note, created_at) VALUES (?, ?, ?, ?)"
        " ON CONFLICT(kind, value) DO UPDATE SET note = excluded.note",
        (kind, canonical, note.strip()[:300], utcnow()),
    )
    row = conn.execute(
        "SELECT id FROM watchlist WHERE kind = ? AND value = ?", (kind, canonical)
    ).fetchone()
    return int(row["id"])


def remove(conn: Any, watch_id: int) -> bool:
    if conn.execute(
        "SELECT 1 FROM watchlist WHERE id = ? AND kind IN ('hash','path')", (watch_id,)
    ).fetchone():
        scanstate.bump(conn)
    cursor = conn.execute("DELETE FROM watchlist WHERE id = ?", (watch_id,))
    return bool(cursor.rowcount)


def rows(conn: Any) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM watchlist ORDER BY kind, value COLLATE NOCASE"
        )
    )


@dataclass(slots=True)
class LocalWatch:
    """Loaded watchlist for one scan; no database access in worker threads."""

    hashes: dict[str, dict[str, Any]] = field(default_factory=dict)
    domains: dict[str, dict[str, Any]] = field(default_factory=dict)
    ips: dict[str, dict[str, Any]] = field(default_factory=dict)
    paths: list[dict[str, Any]] = field(default_factory=list)

    def match_hash(self, digest: str | None) -> list[dict[str, Any]]:
        if not digest:
            return []
        item = self.hashes.get(digest.lower())
        return [item] if item else []

    def match_domain(self, name: str | None) -> list[dict[str, Any]]:
        if not name:
            return []
        item = self.domains.get(name.lower().rstrip("."))
        return [item] if item else []

    def match_ip(self, address: str | None) -> list[dict[str, Any]]:
        if not address:
            return []
        try:
            canonical = str(ipaddress.ip_address(address))
        except ValueError:
            return []
        item = self.ips.get(canonical)
        return [item] if item else []

    def match_path(self, path: str | None) -> list[dict[str, Any]]:
        if not path:
            return []
        target = os.path.normcase(os.path.normpath(os.path.expandvars(str(path))))
        hits: list[dict[str, Any]] = []
        for item in self.paths:
            entry = os.path.normcase(str(item["value"]))
            if target == entry or target.startswith(entry + os.sep):
                hits.append(item)
        return hits

    def match_file(
        self, path: str | None, *digests: str | None
    ) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        seen: set[int] = set()
        for item in self.match_path(path):
            seen.add(int(item["id"]))
            hits.append(item)
        for digest in digests:
            for item in self.match_hash(digest):
                if int(item["id"]) not in seen:
                    seen.add(int(item["id"]))
                    hits.append(item)
        return hits


def load(conn: Any) -> LocalWatch:
    watch = LocalWatch()
    for row in rows(conn):
        item = dict(row)
        if item["kind"] == "hash":
            watch.hashes[str(item["value"]).lower()] = item
        elif item["kind"] == "domain":
            watch.domains[str(item["value"]).lower()] = item
        elif item["kind"] == "ip":
            watch.ips[str(item["value"])] = item
        elif item["kind"] == "path":
            watch.paths.append(item)
    return watch


def record_hit(conn: Any, watch_id: int, *, now: str | None = None) -> None:
    conn.execute(
        "UPDATE watchlist SET last_matched = ?, match_count = match_count + 1 WHERE id = ?",
        (now or utcnow(), watch_id),
    )


def finding_for(
    item: dict[str, Any],
    *,
    context: str,
    evidence: dict[str, Any] | None = None,
) -> RawFinding:
    """One medium finding for a local watchlist hit."""
    value = str(item["value"])
    note = str(item.get("note") or "")
    detail = {
        "kind": item["kind"],
        "value": value,
        "note": note,
        "where": context,
    }
    if evidence:
        detail.update(evidence)
    return RawFinding(
        module=MODULE,
        title=f"Local watchlist hit: {value}",
        description=(
            f"You added this {item['kind']} to the local watchlist"
            + (f" ({note})" if note else "")
            + f". It appeared in {context}."
        ),
        severity="medium",
        dedupe_key=make_dedupe_key(MODULE, f"{item['id']}:{context}", "hit"),
        evidence=detail,
        entity_ref=value,
        guidance_key="local_watchlist",
    )


def path_is_dir(value: str) -> bool:
    try:
        return Path(value).is_dir()
    except OSError:
        return False
