"""Human-friendly time formatting for the UI.

All timestamps are stored in UTC; everything shown to the user is converted to
Pacific Time (British Columbia) and written the way people read a clock:
``3:04pm``, not ``15:04:00+00:00``.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

#: British Columbia. Handles PST/PDT automatically via the tz database.
PACIFIC = ZoneInfo("America/Vancouver")

#: Matches a full ISO-8601 timestamp and nothing else, so the Jinja finalizer
#: cannot touch JSON blobs, rule names or partial strings.
_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$"
)


def _parse(value: str | None) -> datetime | None:
    """Parse a stored timestamp into an aware UTC datetime."""
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def local(value: str | None, *, tz: ZoneInfo = PACIFIC) -> datetime | None:
    """Parse a stored UTC timestamp into the display time zone."""
    moment = _parse(value)
    return moment.astimezone(tz) if moment is not None else None


def _clock(moment: datetime) -> str:
    """``3:04pm`` - 12-hour, no leading zero, lowercase meridiem."""
    return moment.strftime("%I:%M%p").lstrip("0").lower()


def clock_now(*, now: datetime | None = None, tz: ZoneInfo = PACIFIC) -> str:
    """The current Pacific clock, for the server-rendered top bar."""
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return _clock(moment.astimezone(tz))


def when(value: str | None, *, now: datetime | None = None) -> str:
    """Readable Pacific Time: ``3:04pm``, ``yesterday 3:04pm``, ``12 Dec, 3:04pm``."""
    moment = local(value)
    if moment is None:
        return ""
    reference = (now or datetime.now(UTC)).astimezone(PACIFIC)
    today = reference.date()
    if moment.date() == today:
        return _clock(moment)
    if moment.date() == today - timedelta(days=1):
        return f"yesterday {_clock(moment)}"
    if moment.year == reference.year:
        return f"{moment.day} {moment.strftime('%b')}, {_clock(moment)}"
    return f"{moment.day} {moment.strftime('%b %Y')}, {_clock(moment)}"


def display(value: Any, *, now: datetime | None = None) -> Any:
    """Jinja finalizer: convert any bare ISO timestamp into Pacific Time text.

    This is what keeps every template honest without each one formattng by hand.
    """
    if isinstance(value, str) and _ISO_RE.match(value):
        formatted = when(value, now=now)
        return formatted or value
    return value


def age(value: str | None, *, now: datetime | None = None) -> str:
    """Describe how long ago an ISO timestamp was: 'just now', '3 hours ago', 'never'."""
    if not value:
        return "never"
    moment = _parse(value)
    if moment is None:
        return "unknown"

    seconds = ((now or datetime.now(UTC)) - moment).total_seconds()
    if seconds < 0:
        return "just now"
    if seconds < 45:
        return "just now"
    minutes = seconds / 60
    if minutes < 60:
        return f"{int(minutes)} minute{'s' if int(minutes) != 1 else ''} ago"
    hours = minutes / 60
    if hours < 36:
        return f"{int(hours)} hour{'s' if int(hours) != 1 else ''} ago"
    days = hours / 24
    return f"{int(days)} day{'s' if int(days) != 1 else ''} ago"


def hours_since(value: str | None, *, now: datetime | None = None) -> float | None:
    """Age in hours, or ``None`` when unknown."""
    moment = _parse(value)
    if moment is None:
        return None
    return ((now or datetime.now(UTC)) - moment).total_seconds() / 3600
