"""Offline IP-to-country geolocation for the connection map.

The database is DB-IP Lite (CC BY 4.0), downloaded on demand and parsed into
SQLite ranges. Destination IPs are resolved **locally**; only the machine's own
public IP is sent to ipinfo.io, once a month, to place the "you are here" dot.
That trade-off is stated on the map page and can be turned off in Settings.

Nothing here raises into the UI: a failed download or a missing range simply
means "location unknown".
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx

from ..config import get_meta, set_meta
from .base import RetryPolicy, build_client

META_KEY = "geoip"
HOME_META = "home_location"

ATTRIBUTION = "IP Geolocation by DB-IP (https://db-ip.com)"
DB_URL = "https://download.db-ip.com/free/dbip-country-lite-{year}-{month:02d}.csv.gz"
HOME_URL = "https://ipinfo.io/json"

REFRESH_DAYS = 40
HOME_REFRESH_DAYS = 30
MONTHS_BACK = 4
BATCH = 20_000


@dataclass(slots=True)
class GeoStatus:
    installed: bool
    updated: str | None = None
    database: str | None = None
    ranges: int = 0
    source: str | None = None


@dataclass(slots=True)
class GeoPoint:
    country: str
    country_name: str
    lat: float
    lon: float


def _months_back(now: date, count: int) -> Iterator[date]:
    year, month = now.year, now.month
    for _ in range(count):
        yield date(year, month, 1)
        month -= 1
        if month == 0:
            month = 12
            year -= 1


def candidate_urls(now: date | None = None) -> list[str]:
    today = now or datetime.now(UTC).date()
    return [
        DB_URL.format(year=day.year, month=day.month)
        for day in _months_back(today, MONTHS_BACK)
    ]


def load_status(conn: Any) -> GeoStatus:
    raw = get_meta(conn, META_KEY)
    if not raw:
        # A previous run may have populated the table but failed before writing
        # the marker; an empty check is cheap enough on the indexed table.
        count = conn.execute("SELECT COUNT(*) FROM geoip_ranges").fetchone()[0]
        return GeoStatus(installed=bool(count), ranges=int(count))
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return GeoStatus(installed=False)
    if not isinstance(data, dict):
        return GeoStatus(installed=False)
    return GeoStatus(
        installed=bool(data.get("ranges")),
        updated=data.get("updated"),
        database=data.get("database"),
        ranges=int(data.get("ranges") or 0),
        source=data.get("source"),
    )


def is_stale(status: GeoStatus, *, now: datetime | None = None) -> bool:
    if not status.installed or not status.updated:
        return True
    try:
        updated = datetime.fromisoformat(str(status.updated))
    except ValueError:
        return True
    if updated.tzinfo is None:
        updated = updated.replace(tzinfo=UTC)
    return (now or datetime.now(UTC)) - updated > timedelta(days=REFRESH_DAYS)


def _hex_ip(value: str) -> tuple[int, str]:
    address = ipaddress.ip_address(value.strip())
    return address.version, address.packed.hex()


def _rows_from_csv(data: bytes) -> Iterator[tuple[int, str, str, str]]:
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.strip().split(",")
            if len(parts) != 3:
                continue
            start, end, country = parts
            country = country.strip().upper()
            if len(country) != 2 or country == "ZZ":
                continue
            try:
                version, start_hex = _hex_ip(start)
                end_version, end_hex = _hex_ip(end)
            except ValueError:
                continue
            if version != end_version:
                continue
            yield version, start_hex, end_hex, country


def import_csv(
    conn: Any,
    data: bytes,
    *,
    database: str,
    source: str,
    on_batch: Callable[[int], None] | None = None,
    now: str | None = None,
) -> int:
    """Replace the ranges with a fresh DB-IP CSV. Returns the row count."""
    conn.execute("DELETE FROM geoip_ranges")
    batch: list[tuple[int, str, str, str]] = []
    total = 0
    for row in _rows_from_csv(data):
        batch.append(row)
        if len(batch) >= BATCH:
            conn.executemany(
                "INSERT INTO geoip_ranges (version, start_hex, end_hex, country)"
                " VALUES (?, ?, ?, ?)",
                batch,
            )
            total += len(batch)
            batch = []
            if on_batch is not None:
                on_batch(total)
    if batch:
        conn.executemany(
            "INSERT INTO geoip_ranges (version, start_hex, end_hex, country)"
            " VALUES (?, ?, ?, ?)",
            batch,
        )
        total += len(batch)
    set_meta(
        conn,
        META_KEY,
        json.dumps(
            {
                "updated": now or datetime.now(UTC).isoformat(timespec="seconds"),
                "database": database,
                "ranges": total,
                "source": source,
            },
            sort_keys=True,
        ),
    )
    return total


def _download(client: httpx.Client) -> tuple[str, bytes, str] | None:
    retry = RetryPolicy(attempts=3, base_delay=2.0)
    for url in candidate_urls():
        try:
            response = retry.call(lambda u=url: client.get(u, timeout=120.0))
        except httpx.HTTPError:
            continue
        if response.status_code != 200 or not response.content:
            continue
        # dbip-country-lite-2026-12.csv.gz -> 2026-12
        database = url.rsplit("-", 2)[-2] + "-" + url.rsplit("-", 2)[-1][:2]
        return url, response.content, database
    return None


def update(
    conn: Any,
    *,
    client: httpx.Client | None = None,
    force: bool = False,
    on_batch: Callable[[int], None] | None = None,
) -> tuple[GeoStatus, str | None]:
    """Download and install the database if missing, stale, or ``force``."""
    status = load_status(conn)
    if status.installed and not force and not is_stale(status):
        return status, None

    owns_client = client is None
    client = client or build_client(timeout=120.0)
    try:
        fetched = _download(client)
    finally:
        if owns_client:
            client.close()
    if fetched is None:
        return status, "could not download the DB-IP country database"

    url, data, database = fetched
    try:
        import_csv(
            conn,
            data,
            database=database,
            source=url,
            on_batch=on_batch,
        )
    except (OSError, EOFError, ValueError) as exc:
        return status, f"the downloaded database was unreadable: {exc}"
    return load_status(conn), None


def lookup(conn: Any, ip: str) -> GeoPoint | None:
    """Country for one public IP, using the offline ranges."""
    from ..core import countries

    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if not address.is_global:
        return None
    version = address.version
    value = address.packed.hex()
    row = conn.execute(
        "SELECT end_hex, country FROM geoip_ranges"
        " WHERE version = ? AND start_hex <= ? ORDER BY start_hex DESC LIMIT 1",
        (version, value),
    ).fetchone()
    if row is None or str(row["end_hex"]) < value:
        return None
    code = str(row["country"])
    position = countries.position_of(code)
    if position is None:
        return None
    lat, lon = position
    return GeoPoint(country=code, country_name=countries.name_of(code), lat=lat, lon=lon)


# --------------------------------------------------------------------------
# Home location (the only request that carries this machine's own IP)
# --------------------------------------------------------------------------


def _read_home(conn: Any) -> dict[str, Any] | None:
    raw = get_meta(conn, HOME_META)
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _home_is_fresh(home: dict[str, Any] | None, *, now: datetime | None = None) -> bool:
    if not home or not home.get("at"):
        return False
    try:
        at = datetime.fromisoformat(str(home["at"]))
    except ValueError:
        return False
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return (now or datetime.now(UTC)) - at < timedelta(days=HOME_REFRESH_DAYS)


def home_location(
    conn: Any,
    *,
    client: httpx.Client | None = None,
    enabled: bool = True,
) -> dict[str, Any] | None:
    """Approximate this machine's location, cached for 30 days.

    Sends only the request to ipinfo.io - no destination IP and no inventory.
    A stale cached answer is better than no dot when the network is down.
    """
    cached = _read_home(conn)
    if not enabled:
        return None
    if _home_is_fresh(cached):
        return cached

    owns_client = client is None
    client = client or build_client(timeout=10.0)
    try:
        response = client.get(HOME_URL, headers={"Accept": "application/json"})
        if response.status_code != 200:
            return cached
        data = response.json()
    except (httpx.HTTPError, ValueError):
        return cached
    finally:
        if owns_client:
            client.close()

    if not isinstance(data, dict):
        return cached
    loc = str(data.get("loc") or "")
    try:
        lat_text, lon_text = loc.split(",", 1)
        lat, lon = float(lat_text), float(lon_text)
    except (ValueError, TypeError):
        return cached

    home = {
        "ip": data.get("ip"),
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country"),
        "lat": round(lat, 3),
        "lon": round(lon, 3),
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    set_meta(conn, HOME_META, json.dumps(home, sort_keys=True))
    return home


def home_point(conn: Any, *, enabled: bool = True) -> tuple[float, float] | None:
    if not enabled:
        return None
    home = _read_home(conn)
    if not home:
        return None
    try:
        return float(home["lat"]), float(home["lon"])
    except (KeyError, TypeError, ValueError):
        return None


def cached_home(conn: Any) -> dict[str, Any] | None:
    """The last location answer, without any network request."""
    return _read_home(conn)


__all__ = [
    "ATTRIBUTION",
    "GeoPoint",
    "GeoStatus",
    "candidate_urls",
    "cached_home",
    "home_location",
    "home_point",
    "import_csv",
    "is_stale",
    "load_status",
    "lookup",
    "update",
]
