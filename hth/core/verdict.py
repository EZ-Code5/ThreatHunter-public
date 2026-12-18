"""One-sentence verdict for the top of the dashboard.

The dashboard shows a lot of true numbers; the numbers do not answer "am I
okay?". This module turns the same stored facts into a single level, a sentence
and at most three next actions. It deliberately does not invent a security
score: the level is driven by things that are actually wrong, and anything the
app cannot see is left out rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Verdict:
    level: str  # ok | warn | alert
    headline: str
    detail: str
    actions: tuple[dict[str, str], ...]

    @property
    def css(self) -> str:
        return {"ok": "ok", "warn": "warn", "alert": "err"}[self.level]


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _need(count: int) -> str:
    return "needs" if count == 1 else "need"


def _days(hours: float | None) -> str:
    if hours is None:
        return "never refreshed"
    if hours < 48:
        return f"feeds {int(hours)} hour{'s' if int(hours) != 1 else ''} old"
    days = int(hours // 24)
    return f"feeds {days} day{'s' if days != 1 else ''} old"


def build(
    *,
    high: int = 0,
    medium: int = 0,
    waiting: int = 0,
    cis_score: int = 0,
    cis_total: int = 0,
    feeds_total: int = 0,
    feeds_age_hours: float | None = None,
    feed_problems: int = 0,
    last_audit_days: int | None = None,
    audit_state: str | None = None,
    stale_hours: float = 24,
) -> Verdict:
    """Build the verdict from counts that already exist on the dashboard."""
    signals: list[tuple[str, dict[str, str] | None]] = []

    if high > 0:
        signals.append(
            (
                _plural(high, "high-severity finding"),
                {"label": "Review high findings", "href": "/findings?severity=high&status=new"},
            )
        )
    elif medium > 0:
        signals.append(
            (
                _plural(medium, "medium-severity finding"),
                {"label": "Review findings", "href": "/findings?severity=medium&status=new"},
            )
        )
    elif waiting > 0:
        signals.append(
            (
                f"{_plural(waiting, 'finding')} waiting for triage",
                {"label": "Review findings", "href": "/findings?status=new"},
            )
        )

    if not cis_total:
        signals.append(
            (
                "CIS baseline not run",
                {"label": "Run CIS baseline", "href": "/cis"},
            )
        )
    elif cis_score < 70:
        signals.append(
            (
                f"CIS {cis_score}%",
                {"label": "Open CIS baseline", "href": "/cis"},
            )
        )

    if feed_problems:
        signals.append((
            _plural(feed_problems, "failed or stale feed"),
            {"label": "Review feeds", "href": "/threat-scan"},
        ))
    elif feeds_total == 0:
        signals.append(
            (
                "no threat feeds yet",
                {"label": "Set up feeds", "href": "/threat-scan"},
            )
        )
    elif feeds_age_hours is None or feeds_age_hours > stale_hours:
        signals.append(
            (
                _days(feeds_age_hours),
                {"label": "Update feeds", "href": "/threat-scan"},
            )
        )

    if audit_state in {"partial", "failed", "cancelled", "skipped"}:
        signals.append(
            (f"latest audit {audit_state}", {"label": "Review coverage", "href": "#audit-coverage"})
        )
    elif last_audit_days is None:
        signals.append(
            (
                "no full audit has run",
                {"label": "Open setup", "href": "/setup"},
            )
        )
    elif last_audit_days > 2:
        days = last_audit_days
        signals.append(
            (
                f"last audit {days} day{'s' if days != 1 else ''} ago",
                {"label": "Open setup", "href": "/setup"},
            )
        )

    actions: list[dict[str, str]] = []
    seen: set[str] = set()
    for _text, action in signals:
        if action is None or action["href"] in seen:
            continue
        seen.add(action["href"])
        actions.append(action)
        if len(actions) == 3:
            break

    if high > 0:
        level = "alert"
        headline = f"{_plural(high, 'high-severity finding')} {_need(high)} attention"
    elif signals:
        level = "warn"
        headline = f"{_plural(len(signals), 'thing')} {_need(len(signals))} attention"
    else:
        level = "ok"
        headline = "Nothing needs attention"

    return Verdict(
        level=level,
        headline=headline,
        detail=" · ".join(text for text, _action in signals),
        actions=tuple(actions),
    )
