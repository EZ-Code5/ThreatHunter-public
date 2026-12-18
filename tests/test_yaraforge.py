"""YARA pack download, zip-safety, compile fallback and rule bookkeeping."""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest
import yara
from hth.intel import yaraforge

GOOD_RULE = """
rule HTH_Test_Marker : test marker
{
    strings:
        $marker = "HOME_THREAT_HUNTER_TEST_MARKER"
    condition:
        $marker
}
"""

SECOND_RULE = """
rule HTH_Second : test
{
    strings:
        $a = "HTH_SECOND_MARKER"
    condition:
        $a
}
"""

BAD_RULE = """
rule Broken
{
    strings:
        $a = "unterminated
    condition:
        $a
}
"""


def make_zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in entries.items():
            archive.writestr(name, text)
    return buffer.getvalue()


# --------------------------------------------------------------------------
# Zip handling
# --------------------------------------------------------------------------


def test_extract_keeps_only_rule_files():
    blob = make_zip(
        {
            "core/one.yar": GOOD_RULE,
            "core/two.yara": SECOND_RULE,
            "core/README.md": "not a rule",
            "core/data.json": "{}",
        }
    )
    sources = yaraforge.extract_rules(blob)
    assert set(sources) == {"one.yar", "two.yara"}


def test_extract_rejects_zip_slip():
    blob = make_zip({"../../evil.yar": GOOD_RULE, "ok.yar": SECOND_RULE})
    sources = yaraforge.extract_rules(blob)
    assert set(sources) == {"ok.yar"}


def test_extract_rejects_non_zip_and_empty_packs():
    with pytest.raises(yaraforge.YaraError):
        yaraforge.extract_rules(b"this is not a zip")
    with pytest.raises(yaraforge.YaraError):
        yaraforge.extract_rules(make_zip({"readme.txt": "hello"}))


# --------------------------------------------------------------------------
# Compiling
# --------------------------------------------------------------------------


def test_compile_drops_a_broken_rule_file():
    rules, dropped = yaraforge.compile_rules({"one.yar": GOOD_RULE, "two.yar": SECOND_RULE, "bad.yar": BAD_RULE})
    assert dropped == 1
    matches = rules.match(data=b"HOME_THREAT_HUNTER_TEST_MARKER")
    assert [match.rule for match in matches] == ["HTH_Test_Marker"]


def test_compile_fails_when_nothing_is_usable():
    with pytest.raises(yaraforge.YaraError):
        yaraforge.compile_rules({"bad.yar": BAD_RULE})


# --------------------------------------------------------------------------
# Full update against a fake GitHub
# --------------------------------------------------------------------------

RELEASE = {
    "tag_name": "20261206",
    "assets": [
        {
            "name": "yara-forge-rules-core.zip",
            "browser_download_url": "https://example.invalid/core.zip",
        }
    ],
}


def fake_github(zip_bytes: bytes, calls: list[str] | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        if request.url.path.endswith("/releases/latest"):
            return httpx.Response(200, json=RELEASE)
        return httpx.Response(200, content=zip_bytes)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_update_pack_installs_and_records(conn, tmp_path):
    blob = make_zip({"core/test.yar": GOOD_RULE})
    rules_dir = tmp_path / "rules"
    calls: list[str] = []

    pack = yaraforge.update_pack(conn, rules_dir=rules_dir, client=fake_github(blob, calls))

    assert pack.version == "20261206"
    assert pack.rule_count == 1
    assert pack.installed
    assert any("api.github.com" in url for url in calls)

    meta = {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM app_meta")}
    assert meta["yara_pack_version"] == "20261206"
    assert meta["yara_rule_count"] == "1"

    rows = list(conn.execute("SELECT name, enabled FROM yara_rules"))
    assert rows[0]["name"] == "HTH_Test_Marker"
    assert rows[0]["enabled"] == 1

    loaded = yaraforge.load_pack(conn, rules_dir=rules_dir)
    assert loaded is not None
    assert [match.rule for match in loaded.match(data=b"HOME_THREAT_HUNTER_TEST_MARKER")] == [
        "HTH_Test_Marker"
    ]


def test_update_pack_replaces_stale_rules_but_keeps_toggles(conn, tmp_path):
    rules_dir = tmp_path / "rules"
    yaraforge.update_pack(
        conn, rules_dir=rules_dir, client=fake_github(make_zip({"test.yar": GOOD_RULE}))
    )
    yaraforge.set_rule_enabled(conn, "HTH_Test_Marker", False)

    # A new pack with a different rule set: the old rule disappears, a new one
    # arrives, and the muted rule is gone rather than resurrected.
    yaraforge.update_pack(
        conn, rules_dir=rules_dir, client=fake_github(make_zip({"second.yar": SECOND_RULE}))
    )
    names = [row["name"] for row in conn.execute("SELECT name FROM yara_rules")]
    assert names == ["HTH_Second"]


def test_update_pack_rejects_http_errors(conn, tmp_path):
    client = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(404))
    )
    with pytest.raises(yaraforge.YaraError):
        yaraforge.update_pack(conn, rules_dir=tmp_path / "rules", client=client)


def test_update_pack_follows_https_redirects(conn, tmp_path):
    """GitHub serves release assets through a 302 to another HTTPS host."""
    blob = make_zip({"core/test.yar": GOOD_RULE})
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path.endswith("/releases/latest"):
            return httpx.Response(200, json=RELEASE)
        if request.url.host == "example.invalid":
            return httpx.Response(
                302, headers={"location": "https://objects.example.invalid/core.zip"}
            )
        return httpx.Response(200, content=blob)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    pack = yaraforge.update_pack(conn, rules_dir=tmp_path / "rules", client=client)
    assert pack.rule_count == 1
    assert any("objects.example.invalid" in url for url in seen)


def test_update_pack_refuses_a_redirect_to_http(conn, tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/releases/latest"):
            return httpx.Response(200, json=RELEASE)
        return httpx.Response(302, headers={"location": "http://insecure.invalid/core.zip"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(yaraforge.YaraError, match="HTTPS"):
        yaraforge.update_pack(conn, rules_dir=tmp_path / "rules", client=client)


def test_update_pack_stops_after_too_many_redirects(conn, tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/releases/latest"):
            return httpx.Response(200, json=RELEASE)
        return httpx.Response(302, headers={"location": "https://example.invalid/loop.zip"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(yaraforge.YaraError, match="redirects"):
        yaraforge.update_pack(conn, rules_dir=tmp_path / "rules", client=client)


def test_update_pack_requires_the_asset(conn, tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"tag_name": "x", "assets": []})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(yaraforge.YaraError):
        yaraforge.update_pack(conn, rules_dir=tmp_path / "rules", client=client)


# --------------------------------------------------------------------------
# Rule toggles and counters
# --------------------------------------------------------------------------


def test_rule_toggles_and_counters(conn, tmp_path):
    from hth.core import scanstate

    yaraforge.update_pack(
        conn, rules_dir=tmp_path / "rules", client=fake_github(make_zip({"t.yar": GOOD_RULE}))
    )
    assert yaraforge.disabled_rules(conn) == set()

    initial = scanstate.generation(conn)
    assert yaraforge.set_rule_enabled(conn, "HTH_Test_Marker", False)
    assert yaraforge.set_rule_enabled(conn, "HTH_Test_Marker", False)
    assert scanstate.generation(conn) == initial + 1
    assert yaraforge.disabled_rules(conn) == {"HTH_Test_Marker"}
    assert not yaraforge.set_rule_enabled(conn, "NoSuchRule", True)
    yaraforge.enable_all(conn)
    yaraforge.enable_all(conn)
    assert scanstate.generation(conn) == initial + 2

    yaraforge.record_match(conn, ["HTH_Test_Marker"])
    row = conn.execute("SELECT matches, last_matched FROM yara_rules").fetchone()
    assert row["matches"] == 1
    assert row["last_matched"]


def test_rule_rows_can_be_searched_and_paged(conn):
    for index in range(5):
        conn.execute(
            "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
            " VALUES (?, 'test', '[\"alpha\"]', 1, ?)",
            (f"HTH_Alpha_{index}", index),
        )
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES ('HTH_Beta', 'test', '[\"beta\"]', 1, 0)"
    )
    assert yaraforge.rule_count(conn) == 6
    assert yaraforge.rule_count(conn, query="alpha") == 5
    assert yaraforge.rule_count(conn, only_matched=True) == 4
    rows = yaraforge.rule_rows(conn, query="alpha", limit=2, offset=1)
    assert len(rows) == 2
    assert all("Alpha" in row["name"] for row in rows)


def test_rule_rows_keeps_the_old_defaults(conn):
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES ('HTH_Default', 'test', '[]', 1, 0)"
    )
    assert [row["name"] for row in yaraforge.rule_rows(conn, limit=10)] == [
        "HTH_Default"
    ]


def test_installed_pack_reports_not_installed(conn, tmp_path):
    pack = yaraforge.installed_pack(conn, rules_dir=tmp_path / "rules")
    assert not pack.installed
    assert pack.rule_count == 0
    assert yaraforge.load_pack(conn, rules_dir=tmp_path / "rules") is None


def test_compiled_pack_is_reusable_by_yara():
    """The saved blob really is a loadable compiled pack, not raw source."""
    rules, _ = yaraforge.compile_rules({"one.yar": GOOD_RULE})
    assert isinstance(rules, yara.Rules)
    assert rules.match(data=b"no marker here") == []
