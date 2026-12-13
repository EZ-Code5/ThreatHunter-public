"""Retry with backoff for throttled or transient provider answers."""

from __future__ import annotations

import httpx
import pytest
from hth.intel.base import RETRY_STATUS, RetryPolicy


def policy(attempts: int = 3, base_delay: float = 2.0) -> tuple[RetryPolicy, list[float]]:
    waits: list[float] = []
    return RetryPolicy(attempts=attempts, base_delay=base_delay, sleep=waits.append), waits


def response(status: int, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, headers=headers or {})


def test_retry_status_set_is_sane():
    assert 429 in RETRY_STATUS and 503 in RETRY_STATUS
    assert 401 not in RETRY_STATUS and 404 not in RETRY_STATUS and 200 not in RETRY_STATUS


def test_a_successful_call_is_not_retried():
    retry, waits = policy()
    calls = []

    def call() -> httpx.Response:
        calls.append(1)
        return response(200)

    assert retry.call(call).status_code == 200
    assert len(calls) == 1
    assert waits == []


def test_throttling_is_retried_then_succeeds():
    retry, waits = policy(attempts=3, base_delay=2.0)
    answers = [response(429), response(200)]

    result = retry.call(lambda: answers.pop(0))

    assert result.status_code == 200
    assert waits == [2.0], "one backoff before the second attempt"


def test_persistent_failure_returns_the_last_answer():
    retry, waits = policy(attempts=3, base_delay=1.0)
    answers = [response(503), response(503), response(503)]

    result = retry.call(lambda: answers.pop(0))

    assert result.status_code == 503
    assert waits == [1.0, 2.0], "exponential backoff, no fourth attempt"


def test_retry_after_header_wins():
    retry, waits = policy(attempts=2, base_delay=5.0)
    answers = [response(429, {"retry-after": "1.5"}), response(200)]

    assert retry.call(lambda: answers.pop(0)).status_code == 200
    assert waits == [1.5]


def test_retry_after_is_capped():
    retry, waits = policy(attempts=2, base_delay=1.0)
    answers = [response(429, {"retry-after": "9999"}), response(200)]

    retry.call(lambda: answers.pop(0))
    assert waits and waits[0] <= 30.0


def test_garbage_retry_after_falls_back_to_backoff():
    retry, waits = policy(attempts=2, base_delay=3.0)
    answers = [response(429, {"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}), response(200)]

    retry.call(lambda: answers.pop(0))
    assert waits == [3.0]


def test_client_errors_are_not_retried():
    retry, waits = policy(attempts=3)
    calls = []

    def call() -> httpx.Response:
        calls.append(1)
        return response(401)

    assert retry.call(call).status_code == 401
    assert len(calls) == 1 and waits == []


def test_attempts_floor_is_one():
    retry, waits = policy(attempts=0)
    answers = [response(429)]
    assert retry.call(lambda: answers.pop(0)).status_code == 429
    assert waits == []


# --------------------------------------------------------------------------
# A provider end-to-end
# --------------------------------------------------------------------------


def test_virustotal_recovers_from_a_429():
    from hth.intel.base import RateLimiter
    from hth.intel.virustotal import VirusTotal

    calls: list[int] = []
    payload = {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70},
                                "last_analysis_results": {}}}
    }

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "0"})
        return httpx.Response(200, json=payload)

    retry, _waits = policy(attempts=2)
    provider = VirusTotal(
        "key",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        limiter=RateLimiter(100, clock=lambda: 0.0, sleep=lambda _s: None),
        retry=retry,
    )

    intel = provider.lookup_hash("a" * 64)
    assert intel.status == "ok"
    assert len(calls) == 2


@pytest.mark.parametrize("status", [429, 503])
def test_virustotal_reports_throttling_only_after_retries(status: int):
    from hth.intel.base import RateLimiter
    from hth.intel.virustotal import VirusTotal

    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(status)

    retry, _waits = policy(attempts=3, base_delay=0.0)
    provider = VirusTotal(
        "key",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        limiter=RateLimiter(100, clock=lambda: 0.0, sleep=lambda _s: None),
        retry=retry,
    )

    intel = provider.lookup_hash("a" * 64)
    assert len(calls) == 3
    assert intel.status in {"rate_limited", "error"}
