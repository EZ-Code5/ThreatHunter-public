"""Certificate-store snapshots and diffs."""

from __future__ import annotations

import json

from hth import config
from hth.collectors import certificates
from hth.core.models import CollectorContext

PAYLOAD = [
    {
        "store": "LocalMachine\\Root",
        "thumbprint": "AA" * 20,
        "subject": "CN=Example Root",
        "issuer": "CN=Example Root",
        "not_after": "2030-01-01T00:00:00+00:00",
    }
]


def ctx_for(conn, payload):
    return CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=lambda script: json.dumps(payload),
    )


def test_first_scan_is_a_silent_baseline(conn):
    result = certificates.run(ctx_for(conn, PAYLOAD), {})
    assert result.items == 1
    assert result.findings == []
    row = conn.execute("SELECT * FROM certificates").fetchone()
    assert row["present"] == 1
    assert row["baseline"] == 1
    assert row["subject"] == "CN=Example Root"


def test_new_root_raises_medium(conn):
    certificates.run(ctx_for(conn, PAYLOAD), {})
    second = PAYLOAD + [
        {
            "store": "LocalMachine\\Root",
            "thumbprint": "BB" * 20,
            "subject": "CN=Suspicious Root",
            "issuer": "CN=Suspicious Root",
            "not_after": "2031-01-01T00:00:00+00:00",
        }
    ]
    findings = certificates.run(ctx_for(conn, second), {}).findings
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "Suspicious Root" in findings[0].title
    new_row = conn.execute(
        "SELECT baseline FROM certificates WHERE thumbprint = ?", ("BB" * 20,)
    ).fetchone()
    assert new_row["baseline"] == 0


def test_new_trusted_publisher_is_low(conn):
    baseline = PAYLOAD + [
        {
            "store": "LocalMachine\\Trust",
            "thumbprint": "CC" * 20,
            "subject": "CN=Existing Publisher",
            "issuer": "CN=Example CA",
        }
    ]
    certificates.run(ctx_for(conn, baseline), {})
    payload = baseline + [
        {
            "store": "LocalMachine\\Trust",
            "thumbprint": "DD" * 20,
            "subject": "CN=New Publisher",
            "issuer": "CN=Example CA",
        }
    ]
    findings = certificates.run(ctx_for(conn, payload), {}).findings
    trust_findings = [item for item in findings if "Trust" in item.title]
    assert len(trust_findings) == 1
    assert trust_findings[0].severity == "low"


def test_a_store_seen_for_the_first_time_is_silent(conn):
    certificates.run(ctx_for(conn, PAYLOAD), {})
    payload = PAYLOAD + [
        {
            "store": "LocalMachine\\CA",
            "thumbprint": "EE" * 20,
            "subject": "CN=Late CA Store",
            "issuer": "CN=Late CA Store",
        }
    ]
    findings = certificates.run(ctx_for(conn, payload), {}).findings
    assert findings == []
    # A second new cert in the now-known store is a real change.
    payload.append(
        {
            "store": "LocalMachine\\CA",
            "thumbprint": "FF" * 20,
            "subject": "CN=Second CA",
            "issuer": "CN=Second CA",
        }
    )
    findings = certificates.run(ctx_for(conn, payload), {}).findings
    assert any("Second CA" in item.title for item in findings)


def test_removed_certificate_is_info(conn):
    certificates.run(ctx_for(conn, PAYLOAD), {})
    findings = certificates.run(ctx_for(conn, []), {}).findings
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert "removed" in findings[0].title.lower()
    row = conn.execute("SELECT present FROM certificates").fetchone()
    assert row["present"] == 0


def test_duplicate_thumbprints_do_not_crash(conn):
    payload = PAYLOAD + [dict(PAYLOAD[0], subject="CN=Duplicate copy")]
    result = certificates.run(ctx_for(conn, payload), {})
    assert result.items == 1
    assert result.findings == []
    assert conn.execute("SELECT COUNT(*) FROM certificates").fetchone()[0] == 1


def test_unavailable_script_is_reported(conn):
    ctx = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=lambda script: None,
    )
    result = certificates.run(ctx, {})
    assert result.unavailable
    assert result.findings == []
