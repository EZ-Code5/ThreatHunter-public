"""The allow-list: things the user has decided are fine.

Before this module existed, "Mark false positive" only changed a finding's status
and the next scan raised the same finding again. Triage now *sticks*: a false
positive records the hash, path, indicator or device it refers to, and every
collector consults this snapshot before raising anything.

Kinds mirror :func:`add_for_finding`: ``hash``, ``path``, ``indicator``,
``rule``, ``device``.
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass, field
from typing import Any

_VALID_KINDS = {"hash", "path", "indicator", "rule", "device"}

#: Evidence keys and the allow-list kind each one maps to.
_EVIDENCE_KINDS: tuple[tuple[str, str], ...] = (
    ("sha256", "hash"),
    ("path", "path"),
    ("domain", "indicator"),
    ("remote_ip", "indicator"),
    ("mac", "device"),
)


def normalize(kind: str, value: str) -> str:
    text = str(value or "").strip().strip('"')
    if kind == "path":
        return os.path.normcase(os.path.normpath(text))
    return text.lower()


def add(conn: sqlite3.Connection, kind: str, value: str, reason: str = "") -> bool:
    """Insert one entry. Returns False when it was already present."""
    if kind not in _VALID_KINDS:
        raise ValueError(f"invalid allow-list kind: {kind}")
    normalized = normalize(kind, value)
    if not normalized:
        return False
    cursor = conn.execute(
        "INSERT INTO allowlist (kind, value, reason, created_at)"
        " VALUES (?, ?, ?, ?)"
        " ON CONFLICT(kind, value) DO UPDATE SET reason = excluded.reason",
        (kind, normalized, reason[:200], _now()),
    )
    return cursor.rowcount > 0


def add_for_finding(conn: sqlite3.Connection, finding: Any) -> list[tuple[str, str]]:
    """Record whatever a false-positive finding points at. Returns what was added."""
    try:
        evidence = json.loads(finding["evidence"] or "{}")
    except (ValueError, TypeError):
        evidence = {}
    if not isinstance(evidence, dict):
        return []

    title = str(finding["title"] or "")[:120]
    added: list[tuple[str, str]] = []
    for key, kind in _EVIDENCE_KINDS:
        value = evidence.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        if add(conn, kind, value, reason=f"false positive: {title}"):
            added.append((kind, normalize(kind, value)))
    return added


@dataclass(slots=True)
class Allowlist:
    """Read-only snapshot taken once per scan."""

    hashes: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    indicators: set[str] = field(default_factory=set)
    rules: set[str] = field(default_factory=set)
    devices: set[str] = field(default_factory=set)

    def __len__(self) -> int:
        return sum(len(bucket) for bucket in self._buckets())

    def _buckets(self) -> tuple[set[str], ...]:
        return (self.hashes, self.paths, self.indicators, self.rules, self.devices)

    @classmethod
    def load(cls, conn: sqlite3.Connection) -> Allowlist:
        snapshot = cls()
        mapping = {
            "hash": snapshot.hashes,
            "path": snapshot.paths,
            "indicator": snapshot.indicators,
            "rule": snapshot.rules,
            "device": snapshot.devices,
        }
        try:
            rows = conn.execute("SELECT kind, value FROM allowlist")
        except sqlite3.Error:
            return snapshot
        for row in rows:
            bucket = mapping.get(str(row["kind"]))
            if bucket is not None:
                bucket.add(str(row["value"]))
        return snapshot

    def blocks_hash(self, value: str | None) -> bool:
        return bool(value) and str(value).lower() in self.hashes

    def blocks_path(self, value: str | None) -> bool:
        if not value:
            return False
        return normalize("path", str(value)) in self.paths

    def blocks_indicator(self, value: str | None) -> bool:
        return bool(value) and str(value).lower() in self.indicators

    def blocks_rule(self, name: str | None) -> bool:
        return bool(name) and str(name) in self.rules

    def blocks_device(self, mac: str | None) -> bool:
        return bool(mac) and str(mac).lower() in self.devices

    def blocks_hit(self, *, sha256: str | None = None, path: str | None = None) -> bool:
        return self.blocks_hash(sha256) or self.blocks_path(path)


def _now() -> str:
    from .findings import utcnow

    return utcnow()
