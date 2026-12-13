"""Account hygiene: HIBP parsing, k-anonymity, CSV reuse, and the no-storage rule."""

from __future__ import annotations

import hashlib

import httpx
import pytest
from hth import config
from hth.collectors import accounts
from hth.core.models import CollectorContext
from hth.intel.base import RateLimiter
from hth.intel.hibp import HIBP
from hth.intel.pwned import PwnedPasswords


def client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def fast(per_minute: int = 1000) -> RateLimiter:
    return RateLimiter(per_minute, clock=lambda: 0.0, sleep=lambda _s: None)


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )


# --------------------------------------------------------------------------
# Email list
# --------------------------------------------------------------------------


def test_add_and_remove_email(conn):
    assert accounts.add_email(conn, "User@Example.com ") is True
    assert conn.execute("SELECT address FROM emails").fetchone()["address"] == "user@example.com"
    assert accounts.add_email(conn, "user@example.com") is False, "duplicates are ignored"

    accounts.remove_email(conn, "USER@example.com")
    assert accounts.list_emails(conn) == []


def test_invalid_email_is_rejected(conn):
    with pytest.raises(ValueError):
        accounts.add_email(conn, "not-an-email")
    with pytest.raises(ValueError):
        accounts.add_email(conn, "@nope.com")


# --------------------------------------------------------------------------
# HIBP
# --------------------------------------------------------------------------

BREACHES = [
    {
        "Name": "Adobe",
        "Title": "Adobe",
        "Domain": "adobe.com",
        "BreachDate": "2013-10-04",
        "DataClasses": ["Email addresses", "Password hints", "Passwords"],
        "PwnCount": 152445165,
    }
]


def test_hibp_parse():
    hibp = HIBP(
        "key",
        client=client(lambda request: httpx.Response(200, json=BREACHES)),
        limiter=fast(),
    )
    breaches, error = hibp.breaches("user@example.com")
    assert error is None
    assert breaches[0]["name"] == "Adobe"
    assert breaches[0]["pwn_count"] == 152445165
    assert "Passwords" in breaches[0]["data_classes"]


def test_hibp_no_breaches_is_404():
    hibp = HIBP(
        "key", client=client(lambda request: httpx.Response(404)), limiter=fast()
    )
    breaches, error = hibp.breaches("clean@example.com")
    assert breaches == [] and error is None


def test_hibp_without_key():
    hibp = HIBP(None, limiter=fast())
    breaches, error = hibp.breaches("user@example.com")
    assert breaches == [] and error == "not configured"


def test_hibp_encodes_the_address():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode())
        return httpx.Response(404)

    HIBP("key", client=client(handler), limiter=fast()).breaches("a+b@example.com")
    assert seen and "a%2Bb%40example.com" in seen[0]


# --------------------------------------------------------------------------
# Pwned Passwords: the only 5 characters rule
# --------------------------------------------------------------------------


def test_digest_is_standard_sha1():
    prefix, suffix = PwnedPasswords.digest("password")
    digest = hashlib.sha1(b"password").hexdigest().upper()  # noqa: S324 - protocol test
    assert prefix == digest[:5]
    assert suffix == digest[5:]
    assert len(prefix) == 5 and len(suffix) == 35


def test_lookup_sends_only_the_prefix():
    captured: dict[str, str] = {}
    digest = hashlib.sha1(b"hunter2").hexdigest().upper()  # noqa: S324 - protocol test
    body = f"{digest[5:]}:42\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n"

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["path"] = request.url.path
        captured["padding"] = request.headers.get("add-padding", "")
        return httpx.Response(200, text=body)

    found, error = PwnedPasswords(
        client=client(handler), limiter=fast()
    ).lookup("hunter2")

    assert error is None and found == 42
    assert captured["path"] == f"/range/{digest[:5]}"
    assert digest not in captured["url"], "the full hash must never be sent"
    assert "hunter2" not in captured["url"]
    assert captured["padding"] == "true"


def test_lookup_returns_zero_when_absent():
    digest = hashlib.sha1(b"something-unique").hexdigest().upper()  # noqa: S324
    body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:7\r\n"
    pwned = PwnedPasswords(
        client=client(lambda request: httpx.Response(200, text=body)), limiter=fast()
    )
    found, error = pwned.lookup("something-unique")
    assert (found, error) == (0, None)
    assert digest


def test_lookup_handles_http_error():
    pwned = PwnedPasswords(
        client=client(lambda request: httpx.Response(503)), limiter=fast()
    )
    found, error = pwned.lookup("whatever")
    assert found == 0 and error == "HTTP 503"


# --------------------------------------------------------------------------
# CSV reuse audit
# --------------------------------------------------------------------------

CSV_DATA = b"""name,url,username,password
bank,https://bank.example,me,CorrectHorseBattery
mail,https://mail.example,me,CorrectHorseBattery
shop,https://shop.example,me,unique-one
old,https://old.example,me,CorrectHorseBattery
"""


def test_csv_reuse_counts_and_never_returns_passwords():
    summary = accounts.analyze_csv(CSV_DATA)
    assert summary["rows"] == 4
    assert summary["unique"] == 2
    assert summary["reused_passwords"] == 1
    assert summary["accounts_sharing"] == 3
    blob = repr(summary)
    assert "CorrectHorseBattery" not in blob
    assert "unique-one" not in blob


def test_csv_detects_semicolon_delimiter():
    data = b"name;password\na;one\nb;one\n"
    summary = accounts.analyze_csv(data)
    assert summary["rows"] == 2
    assert summary["reused_passwords"] == 1


def test_csv_without_password_column_is_an_error():
    summary = accounts.analyze_csv(b"name,url\nx,https://x\n")
    assert "error" in summary


def test_csv_empty_and_garbage():
    assert "error" in accounts.analyze_csv(b"")
    assert "error" in accounts.analyze_csv(b"a,b\n1,2\n")


def test_csv_pwned_checks_are_capped_and_optional(monkeypatch):
    class FakePwned:
        def digest(self, password: str) -> tuple[str, str]:
            return ("AAAAA", "B" * 35)

        def range_lookup(self, prefix: str) -> dict[str, int]:
            return {"B" * 35: 5}

    monkeypatch.setattr(accounts, "PwnedPasswords", FakePwned)
    summary = accounts.analyze_csv(b"password\none\ntwo\n", check_pwned=True)
    assert summary["checked_pwned"] == 2
    assert summary["found_in_breaches"] == 2


# --------------------------------------------------------------------------
# Breach job
# --------------------------------------------------------------------------


def test_run_without_key_reports_not_configured(conn, monkeypatch):
    monkeypatch.setattr(accounts.secrets, "get_secret", lambda name: None)
    accounts.add_email(conn, "user@example.com")
    result = accounts.run(ctx_for(conn), {})
    assert result.items == 0
    assert any("not configured" in item for item in result.unavailable)


def test_run_stores_breaches_and_raises_one_finding(conn, monkeypatch):
    class FakeHIBP:
        configured = True

        def breaches(self, email: str):
            return (
                [
                    {
                        "name": "Adobe",
                        "domain": "adobe.com",
                        "breach_date": "2013-10-04",
                        "data_classes": ["Passwords", "Email addresses"],
                        "pwn_count": 100,
                    }
                ],
                None,
            )

    monkeypatch.setattr(accounts, "HIBP", lambda key: FakeHIBP())
    monkeypatch.setattr(accounts.secrets, "get_secret", lambda name: "key")
    accounts.add_email(conn, "user@example.com")

    result = accounts.run(ctx_for(conn), {})
    assert len(result.findings) == 1
    assert "Adobe" in result.findings[0].description
    assert "change that password" in result.findings[0].description

    stored = conn.execute("SELECT * FROM breaches").fetchall()
    assert len(stored) == 1
    assert conn.execute("SELECT breach_count FROM emails").fetchone()[0] == 1


# --------------------------------------------------------------------------
# The no-storage rule
# --------------------------------------------------------------------------


def test_password_never_reaches_the_database(conn, monkeypatch):
    secret = "Str0ng!UniquePassword-XYZ"
    monkeypatch.setattr(
        accounts,
        "PwnedPasswords",
        lambda: type(
            "Fake",
            (),
            {"lookup": staticmethod(lambda password: (3, None))},
        )(),
    )
    count, error = accounts.check_password(secret)
    assert (count, error) == (3, None)

    # Search every text column of every table for the password or its hash.
    hashes = {
        hashlib.sha1(secret.encode()).hexdigest(),  # noqa: S324 - test assertion
        hashlib.sha256(secret.encode()).hexdigest(),
    }
    dump: list[str] = []
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
        for row in conn.execute(f"SELECT * FROM {table}"):  # noqa: S608 - test only
            dump.extend(str(value) for value in tuple(row))
    blob = "\n".join(dump)
    assert secret not in blob
    assert not any(candidate in blob for candidate in hashes)
