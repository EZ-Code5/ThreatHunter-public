"""CSRF fallback behaviour for browser and non-browser callers."""

from __future__ import annotations

from types import SimpleNamespace

from hth.security.session import SecurityContext

TOKEN = "csrf-test-token-0123456789abcdef"


def fake(headers: dict[str, str]):
    return SimpleNamespace(headers=headers)


def test_csrf_header_is_required_for_cross_site():
    context = SecurityContext(token=TOKEN, port=8765)
    assert not context.csrf_ok(fake({"sec-fetch-site": "cross-site"}))
    assert not context.csrf_ok(fake({}))


def test_same_origin_no_js_fallback_is_allowed():
    context = SecurityContext(token=TOKEN, port=8765)
    assert context.csrf_ok(fake({"sec-fetch-site": "same-origin"}))


def test_csrf_header_always_works():
    context = SecurityContext(token=TOKEN, port=8765)
    assert context.csrf_ok(fake({"x-hth-csrf": context.csrf_token}))
    assert not context.csrf_ok(fake({"x-hth-csrf": "wrong"}))
