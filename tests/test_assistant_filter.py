"""Natural-language filter parsing for the local AI assistant."""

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


def client_returning(content: str, calls: list | None = None) -> httpx.Client:
    """A real client whose handler answers chat completions with `content`."""

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request.url.path)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": content}}]},
        )

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_parse_filter_maps_valid_json():
    content = (
        '{"severity": "medium", "status": "new", "module": "browsers",'
        ' "q": "trafficlight", "days": 7}'
    )
    client = client_returning(content)
    try:
        result = assistant.parse_filter("trafficlight browsers", SETTINGS, ["Browsers", "Defender"], client=client)
    finally:
        client.close()
    assert result["severity"] == "medium"
    assert result["status"] == "new"
    assert result["module"] == "Browsers"
    assert result["q"] == "trafficlight"
    assert result["days"] == 7


def test_parse_filter_accepts_string_days():
    client = client_returning('{"days": "30"}')
    try:
        result = assistant.parse_filter("last month", SETTINGS, ["Browsers"], client=client)
    finally:
        client.close()
    assert result["days"] == 30


def test_parse_filter_drops_unknown_values():
    content = (
        '{"severity": "critical", "status": "open", "module": "nope",'
        ' "q": "  too   many   spaces  ", "days": 999}'
    )
    client = client_returning(content)
    try:
        result = assistant.parse_filter("find something weird", SETTINGS, ["Browsers", "Defender"], client=client)
    finally:
        client.close()
    assert "severity" not in result
    assert "status" not in result
    assert "module" not in result
    assert "days" not in result
    assert result["q"] == "too many spaces"


def test_parse_filter_raises_on_bad_json():
    client = client_returning("not json")
    try:
        with pytest.raises(assistant.AssistantUnavailable):
            assistant.parse_filter("trafficlight", SETTINGS, ["Browsers", "Defender"], client=client)
    finally:
        client.close()


def test_parse_filter_raises_when_disabled():
    with pytest.raises(assistant.AssistantUnavailable, match="off"):
        assistant.parse_filter("trafficlight", {}, ["Browsers", "Defender"])


def test_daily_brief_caches(conn):
    calls: list[str] = []
    client = client_returning("All quiet in the last 24 hours.", calls)
    try:
        first = assistant.daily_brief(conn, SETTINGS, client=client)
        second = assistant.daily_brief(conn, SETTINGS, client=client)
    finally:
        client.close()
    assert first["text"] == "All quiet in the last 24 hours."
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls.count("/v1/chat/completions") == 1


def test_daily_brief_disabled(conn):
    with pytest.raises(assistant.AssistantUnavailable, match="off"):
        assistant.daily_brief(conn, {})
