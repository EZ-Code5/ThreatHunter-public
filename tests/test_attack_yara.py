"""YARA tags to ATT&CK mapping."""

from __future__ import annotations

from hth.core.attack import for_yara_tags


def test_known_tags_map_to_techniques():
    techniques = for_yara_tags('["ransomware", "powershell"]')
    assert [item.id for item in techniques] == ["T1059.001", "T1486"]


def test_unknown_and_malformed_tags_are_ignored():
    assert for_yara_tags("not json") == []
    assert for_yara_tags(["totally_unknown"]) == []
    assert for_yara_tags(None) == []
