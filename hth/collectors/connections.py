"""Where this PC is talking to, with offline country lookup.

The network scanner looks at the LAN and at *new* outbound destinations. This
module is narrower and always available: it snapshots the established public
connections of this machine, resolves each destination against the offline
DB-IP country database, and stores the result for the world map.

No IP is uploaded. The only external request is the monthly ipinfo.io lookup
that places the "you are here" dot; it carries nothing but the request itself.
"""

from __future__ import annotations

import math
import os
import socket
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psutil

from ..core import countries
from ..core.findings import utcnow
from ..core.models import CollectorContext, CollectorResult
from ..intel import geoip
from ..intel.base import build_client
from ..intel.indicators import is_matchable_ip

MODULE = "connections"

MAX_PEERS = 200
PRUNE_DAYS = 7
MAP_LABELS = 6

#: Equirectangular projection used by the bundled world.svg.
LAT_TOP = 84.0
LAT_BOTTOM = -60.0
MAP_W = 1000.0
MAP_H = 500.0


@dataclass(slots=True)
class Peer:
    ip: str
    port: int
    proto: str
    process: str | None = None
    pid: int | None = None
    status: str | None = None


def collect() -> list[Peer]:
    """Established public connections, excluding this process's own sockets."""
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []

    own = os.getpid()
    peers: list[Peer] = []
    seen: set[tuple[str, int, str]] = set()
    for connection in connections:
        remote = connection.raddr
        if not remote or not remote[0]:
            continue
        if connection.pid == own:
            continue
        proto = "udp" if connection.type == socket.SOCK_DGRAM else "tcp"
        if proto == "tcp" and connection.status not in {
            psutil.CONN_ESTABLISHED,
            psutil.CONN_SYN_SENT,
        }:
            continue
        ip = str(remote[0]).split("%")[0]
        if not is_matchable_ip(ip):
            continue
        key = (ip, int(remote[1]), proto)
        if key in seen:
            continue
        seen.add(key)
        process = None
        try:
            if connection.pid:
                process = psutil.Process(connection.pid).name()
        except (psutil.Error, OSError):
            process = None
        peers.append(
            Peer(
                ip=ip,
                port=int(remote[1]),
                proto=proto,
                process=process,
                pid=connection.pid,
                status=connection.status,
            )
        )
        if len(peers) >= MAX_PEERS:
            break
    return peers


def sync(conn: Any, peers: list[Peer], *, now: str | None = None) -> tuple[int, int]:
    """Store the snapshot, prune old peers, and return (peers, located)."""
    timestamp = now or utcnow()
    located = 0
    for peer in peers:
        point = geoip.lookup(conn, peer.ip)
        if point is not None:
            located += 1
        conn.execute(
            "INSERT INTO map_peers (remote_ip, remote_port, proto, process, status,"
            " country, country_name, lat, lon, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(remote_ip, remote_port, proto) DO UPDATE SET"
            " process = excluded.process, status = excluded.status,"
            " country = excluded.country, country_name = excluded.country_name,"
            " lat = excluded.lat, lon = excluded.lon, last_seen = excluded.last_seen",
            (
                peer.ip,
                peer.port,
                peer.proto,
                peer.process,
                peer.status,
                point.country if point else None,
                point.country_name if point else None,
                point.lat if point else None,
                point.lon if point else None,
                timestamp,
                timestamp,
            ),
        )
    cutoff = (datetime.now(UTC) - timedelta(days=PRUNE_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM map_peers WHERE last_seen < ?", (cutoff,))
    return len(peers), located


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: refresh the geo database if needed, then snapshot peers."""
    result = CollectorResult()
    enabled = bool(ctx.settings.get("enable_geoip", True))
    if not enabled:
        result.unavailable.append(
            "IP geolocation is disabled in Settings, so the map cannot place peers"
        )
        return result

    ctx.advance(1, 3, "Checking the offline geo database")
    with build_client(timeout=120.0) as client:
        status, error = geoip.update(
            ctx.conn,
            client=client,
            on_batch=lambda total: ctx.advance(
                1, 3, f"Importing geo database: {total:,} ranges"
            ),
        )
        if error:
            result.unavailable.append(error)
        elif not status.installed:
            result.unavailable.append("no offline geo database is installed")

        ctx.advance(2, 3, "Locating this PC")
        geoip.home_location(ctx.conn, client=client, enabled=True)

    ctx.advance(3, 3, "Reading established connections")
    peers = collect()
    _count, known = sync(ctx.conn, peers)
    result.items = len(peers)
    countries_seen = {
        row["country"]
        for row in ctx.conn.execute(
            "SELECT DISTINCT country FROM map_peers WHERE country IS NOT NULL"
        )
    }
    result.notes.append(
        f"{len(peers)} public connection(s), {known} located, "
        f"{len(countries_seen)} country/countries"
    )
    ctx.note(f"connection map: {len(peers)} peers")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def recent(conn: Any, *, limit: int = 120) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM map_peers ORDER BY last_seen DESC, remote_ip LIMIT ?",
            (limit,),
        )
    )


def stats(conn: Any) -> dict[str, Any]:
    peers = conn.execute("SELECT COUNT(*) FROM map_peers").fetchone()[0]
    located = conn.execute(
        "SELECT COUNT(DISTINCT country) FROM map_peers WHERE country IS NOT NULL"
    ).fetchone()[0]
    last = conn.execute("SELECT MAX(last_seen) FROM map_peers").fetchone()[0]
    job = conn.execute(
        "SELECT state, finished_at, message FROM jobs WHERE kind = 'connections'"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return {
        "peers": peers,
        "countries": located,
        "last_seen": last,
        "last_job": job,
    }


def project(lat: float, lon: float) -> tuple[float, float]:
    x = (lon + 180.0) / 360.0 * MAP_W
    y = (LAT_TOP - lat) / (LAT_TOP - LAT_BOTTOM) * MAP_H
    return round(x, 1), round(y, 1)


def _arc(x0: float, y0: float, x1: float, y1: float) -> str:
    dx, dy = x1 - x0, y1 - y0
    distance = math.hypot(dx, dy) or 1.0
    # Perpendicular control point; always bow the arc upwards.
    nx, ny = -dy / distance, dx / distance
    if ny > 0:
        nx, ny = -nx, -ny
    lift = min(150.0, distance * 0.22)
    cx, cy = (x0 + x1) / 2 + nx * lift, (y0 + y1) / 2 + ny * lift
    return f"M{x0:.1f},{y0:.1f} Q{cx:.1f},{cy:.1f} {x1:.1f},{y1:.1f}"


def map_view(conn: Any, *, enabled: bool = True) -> dict[str, Any]:
    """Everything the template needs to draw the map."""
    if not enabled:
        return {
            "home": None,
            "home_detail": None,
            "nodes": [],
            "arcs": [],
            "top": [],
            "unknown": 0,
        }
    home = geoip.home_point(conn)
    home_xy = project(*home) if home else None

    grouped: dict[str, dict[str, Any]] = {}
    unknown = 0
    for row in conn.execute(
        "SELECT country, country_name, lat, lon, COUNT(*) AS n,"
        " MAX(last_seen) AS last_seen"
        " FROM map_peers GROUP BY country ORDER BY n DESC"
    ):
        code = row["country"]
        if not code:
            unknown += int(row["n"])
            continue
        lat, lon = row["lat"], row["lon"]
        if lat is None or lon is None:
            position = countries.position_of(code)
            if position is None:
                continue
            lat, lon = position
        x, y = project(float(lat), float(lon))
        grouped[code] = {
            "code": code,
            "name": countries.short_name_of(code),
            "count": int(row["n"]),
            "lat": float(lat),
            "lon": float(lon),
            "x": x,
            "y": y,
            "last_seen": row["last_seen"],
        }

    nodes = sorted(grouped.values(), key=lambda item: item["count"], reverse=True)
    for index, node in enumerate(nodes):
        node["label"] = index < MAP_LABELS
        node["radius"] = min(11.0, 4.0 + math.sqrt(node["count"]) * 1.7)

    arcs: list[dict[str, str]] = []
    if home_xy is not None:
        x0, y0 = home_xy
        for node in nodes:
            x1, y1 = node["x"], node["y"]
            # Draw the shorter way around the world; duplicate across the seam.
            shifted = x1 - 1000.0 if x1 - x0 > 500 else x1 + 1000.0 if x0 - x1 > 500 else None
            target = shifted if shifted is not None else x1
            arcs.append({"d": _arc(x0, y0, target, y1), "country": node["code"]})
            if shifted is not None:
                arcs.append({"d": _arc(x0, y0, shifted + 1000.0 * (1 if shifted < 0 else -1), y1),
                             "country": node["code"]})

    top = nodes[:8]
    home = geoip.cached_home(conn) if home_xy else None
    return {
        "home": {"x": home_xy[0], "y": home_xy[1]} if home_xy else None,
        "home_detail": home,
        "nodes": nodes,
        "arcs": arcs,
        "top": top,
        "unknown": unknown,
    }
