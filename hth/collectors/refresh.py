"""Composite "Refresh & scan" job.

One explicit dashboard press updates the feeds, refreshes the software inventory,
runs the full audit and a quick threat scan, in that order. Every stage and its
current substep are written to ``job_steps`` so the dashboard can show a detailed
progress panel instead of a single line.

The elevated variant runs the same stages. The home-network scan, OTX/HIBP
lookups and driver database remain separate, explicit actions.
"""

from __future__ import annotations

from typing import Any

from ..core.models import CollectorContext, CollectorResult
from ..intel import yaraforge

MODULE = "refresh"

STAGES: tuple[tuple[str, str], ...] = (
    ("feeds", "Threat-intel feeds"),
    ("yara", "YARA rules"),
    ("software", "Software inventory"),
    ("audit", "Full security audit"),
    ("connections", "Connection map"),
    ("scan", "Quick threat scan"),
)


def _mark(ctx: CollectorContext, key: str, message: str) -> None:
    if ctx.job_id is None:
        return
    from ..core import jobs

    jobs.step_message(ctx.conn, ctx.job_id, key, message)


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    from ..core.jobs import JobCancelled
    from . import COLLECTORS

    result = CollectorResult()
    job_id = ctx.job_id
    if job_id is not None:
        from ..core import jobs

        jobs.create_steps(ctx.conn, job_id, list(STAGES))

    original_progress = ctx.progress
    total_stages = len(STAGES)

    for index, (key, label) in enumerate(STAGES, start=1):
        if ctx.cancel_requested is not None and ctx.cancel_requested():
            if job_id is not None:
                from ..core import jobs

                jobs.skip_pending_steps(ctx.conn, job_id, message="cancelled")
            raise JobCancelled()

        if original_progress is not None:
            original_progress(index - 1, total_stages, f"{label}: starting")
        if job_id is not None:
            from ..core import jobs

            jobs.start_step(ctx.conn, job_id, key)

        last_message = ""

        def substep(current: int, total: int, message: str, step_key: str = key) -> None:
            nonlocal last_message
            suffix = f" ({current}/{total})" if total else ""
            last_message = f"{message}{suffix}".strip()
            _mark(ctx, step_key, last_message)

        ctx.progress = substep

        try:
            if key == "feeds":
                stage = COLLECTORS["feeds"](ctx, {})
            elif key == "yara":
                pack = yaraforge.installed_pack(
                    ctx.conn,
                    rules_dir=ctx.paths.rules_dir,
                    package=str(ctx.settings.get("yara_package") or "core"),
                )
                if pack.installed:
                    if job_id is not None:
                        from ..core import jobs

                        jobs.finish_step(
                            ctx.conn,
                            job_id,
                            key,
                            state="skipped",
                            message=f"already installed ({pack.rule_count} rules)",
                        )
                    if original_progress is not None:
                        original_progress(index, total_stages, f"{label}: already installed")
                    continue
                stage = COLLECTORS["yara_update"](ctx, {})
            elif key == "software":
                stage = COLLECTORS["software"](ctx, {})
            elif key == "audit":
                stage = COLLECTORS["audit"](ctx, {})
            elif key == "connections":
                stage = COLLECTORS["connections"](ctx, {})
            else:
                stage = COLLECTORS["threatscan"](ctx, {"mode": "quick"})
            if ctx.publish_stage is not None:
                ctx.publish_stage(stage.findings)
            result.extend(stage)
            if job_id is not None:
                from ..core import jobs

                summary = f"{stage.items} item(s), {len(stage.findings)} finding(s)"
                if stage.unavailable:
                    summary = f"{summary} · {' · '.join(stage.unavailable)}"
                jobs.finish_step(
                    ctx.conn,
                    job_id,
                    key,
                    state="partial" if stage.unavailable else "done",
                    message=summary if stage.unavailable or not last_message else f"{last_message}; {summary}",
                )
        except JobCancelled:
            if job_id is not None:
                from ..core import jobs

                jobs.finish_step(ctx.conn, job_id, key, state="skipped", message="cancelled")
                jobs.skip_pending_steps(ctx.conn, job_id, message="cancelled")
            raise
        except Exception as exc:  # noqa: BLE001 - one stage must not stop the rest
            result.unavailable.append(f"{label}: {type(exc).__name__}: {exc}")
            if job_id is not None:
                from ..core import jobs

                jobs.finish_step(
                    ctx.conn,
                    job_id,
                    key,
                    state="failed",
                    message=f"{type(exc).__name__}: {exc}",
                )
        finally:
            ctx.progress = original_progress

        if original_progress is not None:
            original_progress(index, total_stages, f"{label}: finished")

    ctx.note(f"refresh: {len(result.findings)} finding(s) across {total_stages} stages")
    return result
