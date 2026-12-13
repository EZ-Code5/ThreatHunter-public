"""Tests for YARA rule search helpers in ``hth.intel.yaraforge``."""

from __future__ import annotations

import json

from hth.intel import yaraforge


def test_rule_count_counts_every_row(conn):
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 0)",
        ("Alpha", "general", json.dumps([])),
    )
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 0)",
        ("Beta", "general", json.dumps([])),
    )
    assert yaraforge.rule_count(conn) == 2


def test_search_is_case_insensitive(conn):
    for name in ("HTH_Alpha", "HTH_Beta"):
        conn.execute(
            "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
            " VALUES (?, ?, ?, 1, 0)",
            (name, "general", json.dumps([])),
        )
    assert yaraforge.rule_count(conn, query="alpha") == 1


def test_search_matches_namespace_and_tags(conn):
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 0)",
        ("PersistRule", "powershell", json.dumps(["persistence"])),
    )
    assert yaraforge.rule_count(conn, query="powershell") == 1
    assert yaraforge.rule_count(conn, query="persistence") == 1


def test_only_matched_and_limit_offset(conn):
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 0)",
        ("NoMatch", "general", json.dumps([])),
    )
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 3)",
        ("TopRule", "general", json.dumps([])),
    )
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES (?, ?, ?, 1, 1)",
        ("LowRule", "general", json.dumps([])),
    )

    # only_matched filters out rules that never fired.
    assert yaraforge.rule_count(conn) == 3
    assert yaraforge.rule_count(conn, only_matched=True) == 2
    matched = yaraforge.rule_rows(conn, only_matched=True)
    assert [row["name"] for row in matched] == ["TopRule", "LowRule"]

    # limit/offset paginates over the matched rows ordered matches DESC, name.
    second = yaraforge.rule_rows(conn, only_matched=True, limit=1, offset=1)
    assert [row["name"] for row in second] == ["LowRule"]
