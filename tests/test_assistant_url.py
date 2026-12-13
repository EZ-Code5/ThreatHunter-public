"""Tests for the optional local AI assistant: configured() and validate_base_url()."""

from __future__ import annotations

import pytest
from hth.core import assistant


def test_configured_false_when_ai_disabled() -> None:
    settings = {"ai_enabled": False, "ai_base_url": "http://127.0.0.1:9999/v1"}
    assert assistant.configured(settings) is False


def test_configured_true_for_loopback_endpoint() -> None:
    settings = {"ai_enabled": True, "ai_base_url": "http://127.0.0.1:9999/v1"}
    assert assistant.configured(settings) is True


def test_validate_base_url_rejects_remote_and_accepts_localhost() -> None:
    with pytest.raises(assistant.AssistantUnavailable):
        assistant.validate_base_url("http://example.com/v1")
    assert assistant.validate_base_url("http://localhost:9999/v1") == "http://localhost:9999/v1"
