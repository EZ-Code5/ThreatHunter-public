"""Headless-browser check for the AI spinner and Markdown copy helper.

Runs only when Playwright is installed (the CI ui job). The normal test job
skips it, so the app keeps a small dependency set.
"""

from __future__ import annotations

from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
AI_JS = (ROOT / "hth" / "web" / "static" / "ai.js").read_text(encoding="utf-8")

HTML = """<!doctype html>
<html><head><style>
  .ai-progress { display: none; }
  .ai-progress.show { display: flex; }
  .ai-text { white-space: pre-wrap; }
</style></head>
<body>
  <div id="ai-progress" class="ai-progress"><span class="spinner"></span>Asking local AI…</div>
  <div class="ai-box" data-ai-source="Test finding">
    <p class="ai-text">A local test answer.</p>
    <button type="button" onclick="hthCopyAi(this)">Copy</button>
  </div>
</body></html>"""


def test_spinner_visual_and_markdown_helper():
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch()
        except Exception:
            pytest.skip("Playwright Chromium is not installed")
        context = browser.new_context(permissions=["clipboard-read", "clipboard-write"])
        page = context.new_page()
        page.set_content(HTML)
        page.add_script_tag(content=AI_JS)
        page.evaluate("hthAiInitProgress()")

        page.evaluate(
            """document.body.dispatchEvent(new CustomEvent('htmx:beforeRequest', {
                detail: {requestConfig: {path: '/ai/context/ask'}}
            }))"""
        )
        assert page.evaluate(
            "document.getElementById('ai-progress').classList.contains('show')"
        )
        assert page.eval_on_selector(
            "#ai-progress", "el => getComputedStyle(el).display"
        ) == "flex"

        page.evaluate(
            """document.body.dispatchEvent(new CustomEvent('htmx:afterRequest', {
                detail: {}
            }))"""
        )
        assert not page.evaluate(
            "document.getElementById('ai-progress').classList.contains('show')"
        )

        page.evaluate(
            """document.body.dispatchEvent(new CustomEvent('htmx:beforeRequest', {
                detail: {requestConfig: {path: '/findings/refresh'}}
            }))"""
        )
        assert page.eval_on_selector(
            "#ai-progress", "el => getComputedStyle(el).display"
        ) == "none"

        page.click("button")
        page.wait_for_timeout(900)
        assert page.inner_text("button") == "Copied"

        markdown = page.evaluate("hthAiMarkdown(document.querySelector('.ai-box'))")
        assert markdown.startswith("## Local AI answer")
        assert "**Source:** Test finding" in markdown
        assert "A local test answer." in markdown

        page.evaluate(
            """document.body.dispatchEvent(new CustomEvent('htmx:afterRequest', {
                detail: {}
            }))"""
        )
        assert not page.evaluate(
            "document.getElementById('ai-progress').classList.contains('show')"
        )
        assert page.eval_on_selector(
            "#ai-progress", "el => getComputedStyle(el).display"
        ) == "none"
        context.close()
        browser.close()
