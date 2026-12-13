"""Connection inventory and the map's projections."""

from __future__ import annotations

import gzip
import json
import socket
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import psutil
from hth import config
from hth.collectors import connections
from hth.core.models import CollectorContext
from hth.intel import geoip

SAMPLE_RANGES = (
    "8.8.8.0,8.8.8.255,US\n"
    "1.0.0.0,1.0.0.255,AU\n"
    "2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n"
)


def install(conn) -> None:
    geoip.import_csv(
        conn,
        gzip.compress(SAMPLE_RANGES.encode("utf-8")),
        database="2026-12",
        source="test",
    )


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={"enable_geoip": True},
        run_powershell=None,
        run_command=None,
    )


def peer(ip: str, port: int = 443, process: str = "chrome.exe") -> connections.Peer:
    return connections.Peer(ip=ip, port=port, proto="tcp", process=process, status="ESTABLISHED")


def set_home(conn) -> None:
    config.set_meta(
        conn,
        geoip.HOME_META,
        json.dumps(
            {
                "lat": 49.2827,
                "lon": -123.1207,
                "city": "Vancouver",
                "region": "British Columbia",
                "country": "CA",
                "at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
        ),
    )


def test_projection_places_vancouver_on_the_left_of_the_map():
    x, y = connections.project(49.2827, -123.1207)
    assert 150 < x < 170
    assert 115 < y < 125


def test_sync_stores_the_country_and_centroid(conn):
    install(conn)
    count, located = connections.sync(
        conn, [peer("8.8.8.8"), peer("1.0.0.5", 80, "firefox.exe")]
    )
    assert count == 2
    assert located == 2
    rows = {row["remote_ip"]: row for row in conn.execute("SELECT * FROM map_peers")}
    assert rows["8.8.8.8"]["country"] == "US"
    assert rows["1.0.0.5"]["country"] == "AU"
    assert rows["8.8.8.8"]["lat"] is not None


def test_sync_prunes_peers_older_than_a_week(conn):
    install(conn)
    old = (datetime.now(UTC) - timedelta(days=9)).isoformat(timespec="seconds")
    conn.execute(
        "INSERT INTO map_peers (remote_ip, remote_port, proto, first_seen, last_seen)"
        " VALUES ('9.9.9.9', 1, 'tcp', ?, ?)",
        (old, old),
    )
    connections.sync(conn, [peer("8.8.8.8")])
    ips = {row["remote_ip"] for row in conn.execute("SELECT remote_ip FROM map_peers")}
    assert "9.9.9.9" not in ips


def test_map_view_builds_nodes_and_arcs(conn):
    install(conn)
    set_home(conn)
    connections.sync(
        conn,
        [
            peer("8.8.8.8"),
            peer("2001:4860::8888"),
            peer("1.0.0.5"),
        ],
    )
    view = connections.map_view(conn)
    assert view["home"] is not None
    assert {node["code"] for node in view["nodes"]} == {"US", "AU"}
    assert len(view["arcs"]) >= 2
    assert {arc["country"] for arc in view["arcs"]} == {"US", "AU"}
    assert all(arc["d"].startswith("M") for arc in view["arcs"])
    assert view["top"]
    assert view["unknown"] == 0


def test_map_view_without_a_home_has_no_arcs(conn):
    install(conn)
    connections.sync(conn, [peer("8.8.8.8")])
    view = connections.map_view(conn)
    assert view["home"] is None
    assert view["arcs"] == []
    assert len(view["nodes"]) == 1


def test_map_view_reports_unlocated_peers(conn):
    install(conn)
    connections.sync(conn, [peer("8.8.8.8"), peer("9.9.9.9")])
    view = connections.map_view(conn)
    assert view["unknown"] == 1


def test_geo_disabled_hides_the_whole_map(conn):
    install(conn)
    set_home(conn)
    connections.sync(conn, [peer("8.8.8.8")])
    view = connections.map_view(conn, enabled=False)
    assert view["home"] is None
    assert view["nodes"] == []
    assert view["arcs"] == []


def test_stats_counts_peers_and_countries(conn):
    install(conn)
    connections.sync(conn, [peer("8.8.8.8"), peer("1.0.0.5")])
    stats = connections.stats(conn)
    assert stats["peers"] == 2
    assert stats["countries"] == 2


def test_collect_filters_private_and_own_sockets(monkeypatch):
    fake = [
        SimpleNamespace(
            raddr=("8.8.8.8", 443),
            pid=None,
            status=psutil.CONN_ESTABLISHED,
            type=socket.SOCK_STREAM,
        ),
        SimpleNamespace(
            raddr=("192.168.1.1", 53),
            pid=None,
            status=psutil.CONN_ESTABLISHED,
            type=socket.SOCK_STREAM,
        ),
        SimpleNamespace(
            raddr=("1.1.1.1", 53),
            pid=None,
            status=psutil.CONN_NONE,
            type=socket.SOCK_DGRAM,
        ),
        SimpleNamespace(raddr=(), pid=None, status=psutil.CONN_LISTEN, type=socket.SOCK_STREAM),
    ]
    monkeypatch.setattr(connections.psutil, "net_connections", lambda kind=None: fake)
    peers = connections.collect()
    assert [(item.ip, item.port, item.proto) for item in peers] == [
        ("8.8.8.8", 443, "tcp"),
        ("1.1.1.1", 53, "udp"),
    ]


def test_run_is_honest_when_geoip_is_disabled(conn):
    ctx = ctx_for(conn)
    ctx.settings["enable_geoip"] = False
    result = connections.run(ctx, {})
    assert result.unavailable and "disabled" in result.unavailable[0]
    assert result.items == 0


def test_run_refreshes_and_syncs(conn, monkeypatch):
    install(conn)
    set_home(conn)
    monkeypatch.setattr(
        connections.geoip,
        "update",
        lambda *a, **k: (geoip.load_status(conn), None),
    )
    monkeypatch.setattr(connections.geoip, "home_location", lambda *a, **k: {"lat": 49.0, "lon": -123.0})
    monkeypatch.setattr(connections, "collect", lambda: [peer("8.8.8.8")])
    result = connections.run(ctx_for(conn), {})
    assert result.items == 1
    assert any("1 public connection" in note for note in result.notes)
    assert conn.execute("SELECT COUNT(*) FROM map_peers").fetchone()[0] == 1
