"""Normalised threat indicators and an in-memory matcher.

Feed content is untrusted data. Everything is normalised into one shape and
stored in ``indicators``; nothing from a feed is ever executed or rendered
without escaping.

Matching rules that keep false positives down:

* private, loopback, link-local, multicast and reserved IPs are never stored,
* domains are lower-cased, trailing dots removed, and validated as hostnames,
* URL indicators keep host context separate from direct domain indicators,
* a scan match can only become **High** with confidence >= 70 or two independent
  sources (the same rule the findings engine enforces).
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

#: Indicator types this application understands.
HASH_LENGTHS: dict[int, str] = {32: "md5", 40: "sha1", 64: "sha256"}
TYPE_ORDER = ("sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url", "url_host")

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")

#: Hard cap so a runaway feed cannot exhaust memory.
MAX_INDICATORS = 500_000

#: Shared hosting and CDN domains appear in feeds because someone hosted a
#: sample or payload there. A host-only DNS match cannot distinguish the
#: malicious path from the millions of legitimate ones, so these must never be
#: reported as domain indicators. URL indicators still retain the full path.
SHARED_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "githubusercontent.com",
        "github.io",
        "gitlab.com",
        "bitbucket.org",
        "discord.com",
        "discordapp.com",
        "discordapp.net",
        "discord.gg",
        "dropbox.com",
        "dropboxusercontent.com",
        "mega.nz",
        "mediafire.com",
        "drive.google.com",
        "docs.google.com",
        "sites.google.com",
        "googleusercontent.com",
        "sharepoint.com",
        "onedrive.live.com",
        "1drv.ms",
        "amazonaws.com",
        "cloudfront.net",
        "azureedge.net",
        "blob.core.windows.net",
        "pages.dev",
        "workers.dev",
        "vercel.app",
        "netlify.app",
        "herokuapp.com",
        "wordpress.com",
        "blogspot.com",
        "weebly.com",
        "wixsite.com",
        "notion.site",
        "telegram.org",
        "t.me",
        "pastebin.com",
        "sourceforge.net",
        "appspot.com",
        "web.app",
        "firebaseapp.com",
    }
)


def is_shared_hosting(value: str | None) -> bool:
    """True for a host where a domain-level match is not actionable."""
    name = str(value or "").lower().rstrip(".")
    if not name:
        return False
    return any(name == host or name.endswith("." + host) for host in SHARED_HOSTS)


#: Confidence at which a single-source match may be raised to High.
HIGH_CONFIDENCE = 70


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass(slots=True)
class Indicator:
    """One normalised indicator, as produced by a feed provider."""

    type: str
    value: str
    source: str
    context: str = ""
    confidence: int = 0
    first_seen: str | None = None
    last_seen: str | None = None


def is_matchable_ip(value: str) -> bool:
    """True only for globally routable addresses (RFC1918 etc. are skipped)."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def normalize_value(kind: str, raw: str) -> str | None:
    """Return the canonical form of an indicator, or ``None`` if unusable."""
    text = str(raw or "").strip().strip("'\"")
    if not text:
        return None

    if kind in {"md5", "sha1", "sha256"}:
        lowered = text.lower()
        expected = next((length for length, name in HASH_LENGTHS.items() if name == kind), 0)
        if len(lowered) != expected or not _HEX_RE.match(lowered):
            return None
        return lowered

    if kind in {"ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return None
        family = "ipv4" if address.version == 4 else "ipv6"
        if family != kind:
            return None
        return str(address) if is_matchable_ip(str(address)) else None

    if kind == "domain":
        lowered = text.lower().rstrip(".")
        if lowered.startswith("*."):
            lowered = lowered[2:]
        if not lowered or "/" in lowered or ":" in lowered or " " in lowered:
            return None
        if not _DOMAIN_RE.match(lowered):
            return None
        # A bare IP is never a domain.
        try:
            ipaddress.ip_address(lowered)
        except ValueError:
            return lowered
        return None

    if kind == "url":
        try:
            parts = urlsplit(text)
            if parts.scheme not in {"http", "https", "ftp"} or not parts.hostname:
                return None
            _ = parts.port  # reject malformed ports
        except ValueError:
            return None
        # Paths, credentials and query strings can be case sensitive.
        prefix, sep, hostport = parts.netloc.rpartition("@")
        return parts._replace(netloc=prefix + sep + hostport.lower()).geturl()

    return None


def expand(indicator: Indicator) -> list[Indicator]:
    """One feed entry can yield several indicators (a URL also gives a host)."""
    out: list[Indicator] = []
    value = normalize_value(indicator.type, indicator.value)
    if value is None:
        return out
    out.append(
        Indicator(
            type=indicator.type,
            value=value,
            source=indicator.source,
            context=indicator.context,
            confidence=indicator.confidence,
            first_seen=indicator.first_seen,
            last_seen=indicator.last_seen,
        )
    )
    if indicator.type == "url":
        host = urlsplit(value).hostname or ""
        domain = normalize_value("domain", host)
        if domain:
            out.append(
                Indicator(
                    type="url_host",
                    value=domain,
                    source=indicator.source,
                    context=indicator.context,
                    confidence=indicator.confidence,
                    first_seen=indicator.first_seen,
                )
            )
    return out


def upsert_many(
    conn: sqlite3.Connection,
    indicators: Iterable[Indicator],
    *,
    ttl_days: int = 180,
    now: str | None = None,
) -> int:
    """Insert indicators idempotently. Returns the number of unique rows seen."""
    timestamp = now or utcnow()
    expires = (datetime.now(UTC) + timedelta(days=max(1, ttl_days))).isoformat(timespec="seconds")
    rows: list[tuple[Any, ...]] = []
    seen: set[tuple[str, str, str, str]] = set()

    for indicator in indicators:
        for item in expand(indicator):
            key = (item.type, item.value, item.source, item.context[:200])
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                (
                    item.type,
                    item.value,
                    item.source,
                    item.context[:200],
                    max(0, min(100, int(item.confidence))),
                    item.first_seen,
                    item.last_seen or timestamp,
                    expires,
                )
            )

    if not rows:
        return 0

    conn.executemany(
        "INSERT INTO indicators (type, value, source, context, confidence, first_seen,"
        " last_seen, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(type, value, source, context) DO UPDATE SET"
        " last_seen = excluded.last_seen, expires_at = excluded.expires_at,"
        " confidence = MAX(indicators.confidence, excluded.confidence),"
        " first_seen = COALESCE(indicators.first_seen, excluded.first_seen)",
        rows,
    )
    return len(rows)


def expire(conn: sqlite3.Connection, now: str | None = None) -> int:
    """Delete indicators past their expiry. Returns the number removed."""
    cursor = conn.execute(
        "DELETE FROM indicators WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (now or utcnow(),),
    )
    return int(cursor.rowcount or 0)


def counts(conn: sqlite3.Connection) -> dict[str, int]:
    result: dict[str, int] = {}
    for row in conn.execute("SELECT type, COUNT(*) AS n FROM indicators GROUP BY type"):
        result[row["type"]] = row["n"]
    return result


def clear_source(conn: sqlite3.Connection, source: str) -> int:
    cursor = conn.execute("DELETE FROM indicators WHERE source = ?", (source,))
    return int(cursor.rowcount or 0)


def severity_for(matches: list[dict[str, Any]]) -> tuple[str, bool]:
    """Map a set of indicator matches to (severity, may_be_high)."""
    if not matches:
        return "info", False
    sources = {match.get("source") for match in matches}
    best = max(int(match.get("confidence") or 0) for match in matches)
    if best >= HIGH_CONFIDENCE or len(sources) >= 2:
        return "high", True
    return "medium", False


class IndicatorMatcher:
    """Loads indicators once per scan for fast lookups."""

    def __init__(self, conn: sqlite3.Connection, *, max_age_days: int = 180) -> None:
        self.hashes: dict[str, list[dict[str, Any]]] = {}
        self.ips: dict[str, list[dict[str, Any]]] = {}
        self._conn = conn
        self.domains: dict[str, list[dict[str, Any]]] = {}
        self.total = 0

        cutoff = (datetime.now(UTC) - timedelta(days=max(1, max_age_days))).isoformat(
            timespec="seconds"
        )
        self._cutoff = cutoff
        for row in conn.execute(
            "SELECT type, value, source, context, confidence FROM indicators"
            " WHERE type NOT IN ('url_host', 'url') AND (expires_at IS NULL OR expires_at > ?)"
            " LIMIT ?",
            (cutoff, MAX_INDICATORS),
        ):
            meta = {
                "source": row["source"],
                "context": row["context"],
                "confidence": int(row["confidence"] or 0),
            }
            bucket = self._bucket(row["type"])
            if bucket is None:
                continue
            bucket.setdefault(row["value"], []).append(meta)
            self.total += 1

    def _bucket(self, kind: str) -> dict[str, list[dict[str, Any]]] | None:
        if kind in {"md5", "sha1", "sha256"}:
            return self.hashes
        if kind in {"ipv4", "ipv6"}:
            return self.ips
        if kind == "domain":
            return self.domains
        return None

    def match_hash(self, value: str | None) -> list[dict[str, Any]]:
        if not value:
            return []
        return self.hashes.get(value.lower(), [])

    def match_ip(self, value: str | None) -> list[dict[str, Any]]:
        if not value:
            return []
        return self.ips.get(value, [])

    def match_url(self, value: str | None) -> list[dict[str, Any]]:
        """Match a supplied full URL. DNS observations never call this."""
        url = normalize_value("url", value or "")
        if not url:
            return []
        # Use the existing (type, value) index. DNS scans do not need URL rows in memory.
        return [dict(row) for row in self._conn.execute(
            "SELECT source, context, confidence FROM indicators WHERE type = 'url'"
            " AND value = ? AND (expires_at IS NULL OR expires_at > ?)",
            (url, self._cutoff),
        )]

    def match_domain(self, value: str | None) -> list[dict[str, Any]]:
        """Exact match, then parent-domain windows (up to four labels)."""
        if not value:
            return []
        name = value.lower().rstrip(".")
        if is_shared_hosting(name):
            return []
        hits = list(self.domains.get(name, []))
        if hits:
            return hits
        labels = name.split(".")
        for index in range(1, min(4, len(labels) - 1)):
            candidate = ".".join(labels[index:])
            if candidate in self.domains:
                if is_shared_hosting(candidate):
                    return []
                return self.domains[candidate]
        return []
