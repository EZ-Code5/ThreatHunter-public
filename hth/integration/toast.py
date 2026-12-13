"""Windows toast notifications, with a no-op fallback.

``win11toast`` is optional: if it is missing or the WinRT call fails (some
locked-down or headless sessions), :func:`notify` returns ``False`` and the app
carries on. Notifications are a convenience, never a requirement.
"""

from __future__ import annotations

import logging
import threading

_log = logging.getLogger("hth.toast")

_available: bool | None = None

#: The WinRT call can wait for the notification to be dismissed. A job must never
#: block on a convenience notification, so give up waiting after this many seconds.
_NOTIFY_TIMEOUT = 2.0


def available() -> bool:
    """True when a working toast backend is importable."""
    global _available
    if _available is None:
        try:
            import win11toast  # noqa: F401

            _available = True
        except Exception:
            _available = False
    return bool(_available)


def notify(title: str, message: str, *, severity: str = "info") -> bool:
    """Show a toast without ever blocking the caller. Returns False if unavailable."""
    if not available():
        return False
    outcome = {"shown": False}

    def show() -> None:
        try:
            from win11toast import toast

            toast(title[:120], message[:400], duration="short")
            outcome["shown"] = True
        except Exception as exc:  # pragma: no cover - depends on the session
            _log.debug("toast failed: %s", type(exc).__name__)

    worker = threading.Thread(target=show, name="hth-toast", daemon=True)
    worker.start()
    worker.join(_NOTIFY_TIMEOUT)
    # A still-running worker has already handed the toast to WinRT; treating that
    # as success is more honest than reporting failure and starting another.
    return bool(outcome["shown"] or worker.is_alive())
