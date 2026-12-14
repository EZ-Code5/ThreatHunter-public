"""Local AI assistant: loopback guard, mocked calls and cache."""

from __future__ import annotations

import httpx
import pytest
from hth.core import assistant

SETTINGS = {
    "ai_enabled": True,
    "ai_base_url": "http://127.0.0.1:9999/v1",
    "ai_model": "qwen4",
    "ai_max_tokens": 200,
}


def client_for(calls, *, fail: bool = False) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if fail:
            raise httpx.ConnectError("offline", request=request)
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "qwen4"}]})
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "Local test explanation."}}]},
        )

    return httpx.Client(transport=httpx.MockTransport(handler))


def insert_finding(conn, title="Test finding", module="test", evidence="{}") -> int:
    conn.execute(
        "INSERT INTO findings (dedupe_key, module, severity, title, description, evidence,"
        " entity_ref, status, first_seen, last_seen, occurrences, guidance_key)"
        " VALUES (?, ?, 'low', ?, 'Description', ?, 'x', 'new', 'now', 'now', 1, '')",
        (f"ai:{title}", module, title, evidence),
    )
    return int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])


def test_explain_uses_mock_and_caches(conn):
    finding_id = insert_finding(conn)
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.explain_finding(conn, row, SETTINGS, client=client)
        second = assistant.explain_finding(conn, row, SETTINGS, client=client)
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_explain_is_disabled_by_default(conn):
    finding_id = insert_finding(conn)
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    with pytest.raises(assistant.AssistantUnavailable, match="off"):
        assistant.explain_finding(conn, row, {})


def test_unreachable_model_is_soft(conn):
    finding_id = insert_finding(conn)
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    client = client_for([], fail=True)
    try:
        with pytest.raises(assistant.AssistantUnavailable, match="reachable|answer"):
            assistant.explain_finding(conn, row, SETTINGS, client=client)
    finally:
        client.close()


def test_test_connection_lists_models(conn):
    calls: list[str] = []
    client = client_for(calls)
    try:
        assert assistant.test_connection(SETTINGS, client=client) == ["qwen4"]
    finally:
        client.close()


def test_group_summary_caches(conn):
    first = insert_finding(conn, "First")
    second = insert_finding(conn, "Second")
    calls: list[str] = []
    client = client_for(calls)
    try:
        result = assistant.summarize_group(conn, [first, second], SETTINGS, client=client)
    finally:
        client.close()
    assert result["text"] == "Local test explanation."
    assert result["cached"] is False


def test_answer_question_caches(conn):
    finding_id = insert_finding(conn)
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.answer_question(conn, row, "Is this normal?", SETTINGS, client=client)
        second = assistant.answer_question(conn, row, "Is this normal?", SETTINGS, client=client)
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_answer_question_requires_text(conn):
    finding_id = insert_finding(conn)
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    with pytest.raises(ValueError, match="question"):
        assistant.answer_question(conn, row, "   ", SETTINGS)


def test_answer_question_is_disabled_by_default(conn):
    finding_id = insert_finding(conn)
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    with pytest.raises(assistant.AssistantUnavailable, match="off"):
        assistant.answer_question(conn, row, "Is this normal?", {})


def test_changed_since_yesterday_caches(conn):
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.changed_since_yesterday(conn, SETTINGS, client=client)
        second = assistant.changed_since_yesterday(conn, SETTINGS, client=client)
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_explain_anomalies_caches(conn):
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.explain_anomalies(conn, SETTINGS, client=client)
        second = assistant.explain_anomalies(conn, SETTINGS, client=client)
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_answer_group_question_caches(conn):
    first_id = insert_finding(conn, "First")
    second_id = insert_finding(conn, "Second")
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.answer_group_question(
            conn, [first_id, second_id], "Do these share a cause?", SETTINGS, client=client
        )
        second = assistant.answer_group_question(
            conn, [first_id, second_id], "Do these share a cause?", SETTINGS, client=client
        )
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_explain_yara_rule_caches(conn):
    finding_id = insert_finding(
        conn,
        "YARA rule matched: sample.exe",
        module="threatscan",
        evidence='{"rules": ["HTH_Test_Rule"], "path": "C:\\\\x\\\\sample.exe"}',
    )
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES ('HTH_Test_Rule', 'test', '[\"test\"]', 1, 1)"
    )
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.explain_yara_rule(conn, row, SETTINGS, client=client)
        second = assistant.explain_yara_rule(conn, row, SETTINGS, client=client)
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_explain_yara_requires_a_rule_name(conn):
    finding_id = insert_finding(conn, "No rule here", module="threatscan")
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    with pytest.raises(ValueError, match="no YARA rule"):
        assistant.explain_yara_rule(conn, row, SETTINGS)


def test_explain_yara_rule_name_caches(conn):
    conn.execute(
        "INSERT INTO yara_rules (name, namespace, tags, enabled, matches)"
        " VALUES ('HTH_Rule_Name', 'test', '[\"test\"]', 1, 2)"
    )
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.explain_yara_rule_name(
            conn, "HTH_Rule_Name", SETTINGS, client=client
        )
        second = assistant.explain_yara_rule_name(
            conn, "HTH_Rule_Name", SETTINGS, client=client
        )
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_answer_context_caches_for_a_domain(conn):
    conn.execute(
        "INSERT INTO dns_history (name, resolved_ip, first_seen, last_seen)"
        " VALUES ('example.test', '203.0.113.10', 'now', 'now')"
    )
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.answer_context(
            conn, "domain", "example.test", "Where did this resolve?", SETTINGS, client=client
        )
        second = assistant.answer_context(
            conn, "domain", "example.test", "Where did this resolve?", SETTINGS, client=client
        )
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_answer_context_rejects_unknown_kind(conn):
    with pytest.raises(ValueError, match="unknown context"):
        assistant.answer_context(conn, "bogus", "x", "why?", SETTINGS)


def test_context_facts_for_a_timeline_finding(conn):
    finding_id = insert_finding(conn, "Timeline finding")
    facts = assistant.context_facts(conn, "timeline", f"finding:{finding_id}")
    assert facts["event_kind"] == "finding"
    assert facts["title"] == "Timeline finding"


def test_answer_posture_caches(conn):
    calls: list[str] = []
    client = client_for(calls)
    try:
        first = assistant.answer_posture(
            conn, "What is my biggest risk?", SETTINGS, client=client
        )
        second = assistant.answer_posture(
            conn, "What is my biggest risk?", SETTINGS, client=client
        )
    finally:
        client.close()
    assert first["text"] == "Local test explanation."
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_context_facts_for_software_history(conn):
    conn.execute(
        "INSERT INTO software_updates (package_id, name, state, output, started_at, finished_at)"
        " VALUES ('Test.App', 'Test App', 'failed', 'winget error 0x8A15002B', 'now', 'now')"
    )
    history_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    facts = assistant.context_facts(conn, "software_update", str(history_id))
    assert facts["name"] == "Test App"
    assert "0x8A15002B" in facts["output"]
