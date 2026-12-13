"""The since-yesterday digest."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from hth.core import digest


def stamp(*, hours_ago: float = 0) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat(timespec="seconds")


def seed(conn) -> None:
    recent = stamp(hours_ago=2)
    old = stamp(hours_ago=48)
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, evidence, status,"
        " first_seen, last_seen, occurrences) VALUES"
        " ('digest-high','test','high','new high','{}','new',?,?,1),"
        " ('digest-low','test','low','new low','{}','new',?,?,1),"
        " ('digest-old','test','high','old high','{}','new',?,?,1),"
        " ('digest-fp','test','high','false positive','{}','false_positive',?,?,1)",
        (recent, recent, recent, recent, old, old, recent, recent),
    )
    conn.execute(
        "INSERT INTO persistence_entries (entry_key, location, name, first_seen, last_seen)"
        " VALUES ('d1','run','a.exe',?,?), ('d2','run','b.exe',?,?), ('d3','task','old',?,?)",
        (recent, recent, recent, recent, old, old),
    )
    conn.execute(
        "INSERT INTO devices (mac, ip, hostname, first_seen, last_seen)"
        " VALUES ('aa:bb', '10.0.0.5', 'phone', ?, ?)",
        (recent, recent),
    )
    conn.execute(
        "INSERT INTO listeners (proto, address, port, process, first_seen, last_seen)"
        " VALUES ('tcp', '0.0.0.0', 8080, 'app.exe', ?, ?)",
        (recent, recent),
    )
    conn.execute(
        "INSERT INTO net_endpoints (process_path, remote_ip, remote_port, proto, first_seen,"
        " last_seen) VALUES ('chrome.exe','1.1.1.1',443,'tcp',?,?),"
        " ('chrome.exe','8.8.8.8',443,'tcp',?,?)",
        (recent, recent, recent, recent),
    )
    conn.execute(
        "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen) VALUES"
        " ('new.example','1.1.1.1',?,?), ('old.example','8.8.8.8',?,?)",
        (recent, recent, old, old),
    )
    conn.execute(
        "INSERT INTO sources (name, kind, status, last_ok) VALUES ('otx','feed','ok',?)",
        (recent,),
    )


def test_the_digest_counts_only_the_window(conn):
    seed(conn)
    data = digest.build(conn)
    assert data["findings"]["total"] == 2, "false positives and old findings are excluded"
    assert data["findings"]["by_severity"] == {"high": 1, "medium": 0, "low": 1, "info": 0}
    assert data["persistence"]["total"] == 2
    assert data["devices"]["total"] == 1
    assert data["listeners"]["total"] == 1
    assert data["endpoints"] == 2
    assert data["domains"] == 1
    assert data["feeds"]["updated"] == 1
    assert data["has_news"] is True


def test_the_summary_reads_like_a_sentence(conn):
    seed(conn)
    summary = digest.build(conn)["summary"]
    assert "2 new findings" in summary
    assert "2 new auto-starts" in summary
    assert "1 new device" in summary
    assert "1 new domain" in summary


def test_a_quiet_day_says_so(conn):
    data = digest.build(conn)
    assert data["has_news"] is False
    assert data["summary"] == "Nothing new since yesterday."
    assert data["total"] == 0


def test_the_window_can_be_narrowed(conn):
    seed(conn)
    data = digest.build(conn, hours=1)
    assert data["findings"]["total"] == 0
    assert data["has_news"] is False


def test_new_findings_are_ordered_by_severity(conn):
    seed(conn)
    items = digest.build(conn)["findings"]["items"]
    assert items[0]["severity"] == "high"
