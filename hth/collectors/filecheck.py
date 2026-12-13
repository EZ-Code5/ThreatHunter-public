"""File checker: hash, real type, signature and hash-reputation for one file.

Nothing here uploads a file. VirusTotal and MalwareBazaar are asked about the
SHA-256 only, and answers are cached by hash so repeat checks cost nothing.
"""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core import watchlist
from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.signatures import resolve as resolve_signatures
from ..intel import HashIntel, MalwareBazaar, VirusTotal, cache_get, cache_put
from ..security import secrets
from .filescan import FileAnalysis, analyze

MODULE = "filescan"

#: Beyond this many engine hits, a hash is treated as confirmed malware.
MALICIOUS_POSITIVES = 3


@dataclass(slots=True)
class Verdict:
    """The checker's conclusion plus the reasons behind it."""

    level: str = "unknown"  # clean | suspicious | malicious | unknown
    reasons: list[str] = field(default_factory=list)

    @property
    def is_notable(self) -> bool:
        return self.level in {"suspicious", "malicious"}


def _providers(settings: dict[str, Any]) -> tuple[VirusTotal | None, MalwareBazaar | None]:
    """Build providers from Credential Manager. Missing keys or toggles -> None."""
    vt: VirusTotal | None = None
    mb: MalwareBazaar | None = None
    if settings.get("enable_virustotal", True):
        key = secrets.get_secret("virustotal_api_key")
        vt = VirusTotal(key) if key else None
    if settings.get("enable_malwarebazaar", True):
        key = secrets.get_secret("abusech_auth_key")
        mb = MalwareBazaar(key) if key else None
    return vt, mb


def _lookup(
    ctx: CollectorContext,
    sha256: str,
    provider: VirusTotal | MalwareBazaar | None,
    name: str,
) -> HashIntel | None:
    """Cache-first lookup, tolerant of every failure mode."""
    if provider is None:
        return None
    cached = cache_get(ctx.conn, sha256, name)
    if cached is not None:
        return cached
    intel = provider.lookup_hash(sha256)
    cache_put(ctx.conn, sha256, intel)
    return intel


def decide(
    analysis: FileAnalysis,
    *,
    sig_status: str | None,
    vt: HashIntel | None,
    mb: HashIntel | None,
    user_writable: bool = False,
) -> Verdict:
    """Turn raw evidence into one verdict plus human-readable reasons.

    Deliberately conservative: one VirusTotal detection is ``suspicious``, three
    or a MalwareBazaar record is ``malicious``. Everything else is ``clean`` only
    when something positive is actually known, otherwise ``unknown``.

    Signature rules only apply to binaries. A PowerShell or batch script never
    carries an Authenticode signature, so treating "unsigned" as suspicious for
    scripts would flag every script the user owns.
    """
    malicious: list[str] = []
    suspicious: list[str] = []

    if mb is not None and mb.found:
        label = f" ({mb.family})" if mb.family else ""
        malicious.append(f"Listed in MalwareBazaar{label}")

    if vt is not None and vt.positives:
        if vt.positives >= MALICIOUS_POSITIVES:
            malicious.append(f"VirusTotal: {vt.positives}/{vt.total or '?'} engines flagged it")
        else:
            suspicious.append(f"VirusTotal: {vt.positives}/{vt.total or '?'} engines flagged it")

    if analysis.is_pe:
        if sig_status == "invalid":
            suspicious.append("The Authenticode signature is present but does not validate")
        elif sig_status == "unsigned" and user_writable:
            suspicious.append("Unsigned binary in a user-writable folder")

    if malicious:
        return Verdict("malicious", malicious + suspicious)
    if suspicious:
        return Verdict("suspicious", suspicious)

    evidence = (analysis.is_pe and sig_status in {"valid", "untrusted"}) or (
        vt is not None and vt.status == "ok"
    )
    return Verdict("clean" if evidence else "unknown", [])


def _is_user_writable(path: str) -> bool:
    from .persistence.rules import is_user_writable

    return is_user_writable(path)


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: analyse exactly one file (``params["path"]``)."""
    result = CollectorResult()
    raw_path = str((params or {}).get("path") or "").strip().strip('"')
    if not raw_path:
        raise ValueError("no path supplied")

    path = str(Path(raw_path).expanduser())
    limit_mb = int(ctx.settings.get("scan_size_limit_mb", 64))
    limit = max(1, limit_mb) * 1024 * 1024

    ctx.advance(1, 5, "Reading file")
    analysis = analyze(path, max_bytes=limit)
    if analysis.error and analysis.size == 0:
        raise FileNotFoundError(analysis.error or "file not readable")

    ctx.advance(2, 5, "Checking signature")
    # Signatures only exist for binaries and installable containers. Reporting
    # "unsigned" for a .txt or .ps1 would be technically true and useless.
    signature = None
    sig_status: str | None = None
    if analysis.is_pe or analysis.filetype in {
        "MSI installer",
        "OLE compound file",
        "OLE document (legacy Office)",
    }:
        signatures = resolve_signatures(ctx.conn, [path], ctx.run_powershell)
        signature = signatures.get(path)
        sig_status = signature.status if signature else "unknown"

    vt: HashIntel | None = None
    mb: HashIntel | None = None
    if analysis.sha256:
        ctx.advance(3, 5, "Asking VirusTotal")
        vt_provider, mb_provider = _providers(ctx.settings)
        vt = _lookup(ctx, analysis.sha256, vt_provider, "virustotal")
        ctx.advance(4, 5, "Asking MalwareBazaar")
        mb = _lookup(ctx, analysis.sha256, mb_provider, "malwarebazaar")

    verdict = decide(
        analysis,
        sig_status=sig_status,
        vt=vt,
        mb=mb,
        user_writable=_is_user_writable(path),
    )

    ctx.advance(5, 5, "Recording result")
    _store_check(ctx, analysis, signature, vt, mb, verdict)
    result.items = 1

    if verdict.is_notable and analysis.sha256:
        from ..core.allowlist import Allowlist

        allowed = Allowlist.load(ctx.conn).blocks_hit(sha256=analysis.sha256, path=path)
        if allowed:
            result.notes.append(
                f"{Path(path).name} is allow-listed, so no finding was raised for it."
            )
        else:
            result.findings.append(_finding(path, analysis, signature, vt, mb, verdict))

    watch_hits = watchlist.load(ctx.conn).match_file(
        path, analysis.sha256, analysis.sha1, analysis.md5
    )
    if watch_hits:
        from ..core.allowlist import Allowlist

        allowed = Allowlist.load(ctx.conn).blocks_hit(
            sha256=analysis.sha256, path=path
        )
        if not allowed:
            for item in watch_hits:
                result.findings.append(
                    watchlist.finding_for(
                        item,
                        context=f"file check {path}",
                        evidence={
                            "path": path,
                            "sha256": analysis.sha256,
                            "size": analysis.size,
                        },
                    )
                )
                watchlist.record_hit(ctx.conn, int(item["id"]))

    if (params or {}).get("temporary"):
        # A dragged-in file is copied into the app's cache to be analysed; that
        # copy is ours and is removed immediately. The user's original never moves.
        with contextlib.suppress(OSError):
            Path(path).unlink(missing_ok=True)

    ctx.note(
        f"file check complete: {Path(path).name} -> {verdict.level}"
        + (f" ({'; '.join(verdict.reasons)})" if verdict.reasons else "")
    )
    return result


def _store_check(
    ctx: CollectorContext,
    analysis: FileAnalysis,
    signature: Any,
    vt: HashIntel | None,
    mb: HashIntel | None,
    verdict: Verdict,
) -> int:
    detail = {
        "reasons": verdict.reasons,
        "error": analysis.error,
        "is_pe": analysis.is_pe,
        "vt": vt.as_payload() if vt is not None else None,
        "mb": mb.as_payload() if mb is not None else None,
    }
    cursor = ctx.conn.execute(
        "INSERT INTO file_checks (job_id, path, size, filetype, sha256, sha1, md5, sig_status,"
        " signer, vt_positives, vt_total, vt_names, mb_family, mb_tags, mb_first_seen, verdict,"
        " detail, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            ctx.job_id,
            analysis.path,
            analysis.size,
            analysis.filetype,
            analysis.sha256,
            analysis.sha1,
            analysis.md5,
            getattr(signature, "status", None),
            getattr(signature, "signer", None),
            vt.positives if vt is not None else None,
            vt.total if vt is not None else None,
            json.dumps(vt.names if vt is not None else [], default=str),
            mb.family if mb is not None else None,
            json.dumps(mb.tags if mb is not None else [], default=str),
            mb.first_seen if mb is not None else None,
            verdict.level,
            json.dumps(detail, default=str),
            utcnow(),
        ),
    )
    return int(cursor.lastrowid or 0)


def _finding(
    path: str,
    analysis: FileAnalysis,
    signature: Any,
    vt: HashIntel | None,
    mb: HashIntel | None,
    verdict: Verdict,
) -> RawFinding:
    severity = "high" if verdict.level == "malicious" else "medium"
    return RawFinding(
        module=MODULE,
        title=f"{verdict.level.capitalize()} file: {Path(path).name}",
        description=" ".join(verdict.reasons) or "Flagged by the file checker.",
        severity=severity,  # type: ignore[arg-type]
        dedupe_key=make_dedupe_key(MODULE, str(analysis.sha256), verdict.level),
        evidence={
            "path": path,
            "sha256": analysis.sha256,
            "filetype": analysis.filetype,
            "size": analysis.size,
            "sig_status": getattr(signature, "status", None),
            "signer": getattr(signature, "signer", None),
            "vt": vt.as_payload() if vt is not None else None,
            "mb": mb.as_payload() if mb is not None else None,
        },
        entity_ref=analysis.sha256,
        guidance_key="file_malicious" if verdict.level == "malicious" else "file_suspicious",
        escalate=verdict.level == "malicious",
    )


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def recent_checks(conn: Any, limit: int = 20) -> list[Any]:
    return list(
        conn.execute("SELECT * FROM file_checks ORDER BY id DESC LIMIT ?", (limit,))
    )


def get_check(conn: Any, check_id: int) -> Any | None:
    return conn.execute("SELECT * FROM file_checks WHERE id = ?", (check_id,)).fetchone()


__all__ = ["Verdict", "decide", "get_check", "recent_checks", "run"]
