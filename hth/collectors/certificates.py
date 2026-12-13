"""Certificate-store snapshots and diffs.

Reads the Windows certificate provider (no TLS interception, no network). New
certificates in a trust store are a classic MITM/corporate-proxy signal, and a
removed root is worth knowing too. The first scan is a silent baseline.
"""

from __future__ import annotations

import json
from typing import Any

from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding

MODULE = "certificates"

#: Stores where a new certificate changes what Windows will trust.
TRUST_STORES = {
    "LocalMachine\\Root",
    "LocalMachine\\CA",
    "LocalMachine\\AuthRoot",
    "CurrentUser\\Root",
    "CurrentUser\\CA",
}
ALL_STORES = TRUST_STORES | {"LocalMachine\\Trust", "CurrentUser\\Root", "CurrentUser\\CA", "CurrentUser\\Trust"}

_SCRIPT = r"""
$stores = @(
    @{ path = 'Cert:\LocalMachine\Root';     name = 'LocalMachine\Root' },
    @{ path = 'Cert:\LocalMachine\CA';       name = 'LocalMachine\CA' },
    @{ path = 'Cert:\LocalMachine\AuthRoot'; name = 'LocalMachine\AuthRoot' },
    @{ path = 'Cert:\LocalMachine\Trust';    name = 'LocalMachine\Trust' },
    @{ path = 'Cert:\CurrentUser\Root';      name = 'CurrentUser\Root' },
    @{ path = 'Cert:\CurrentUser\CA';        name = 'CurrentUser\CA' },
    @{ path = 'Cert:\CurrentUser\Trust';     name = 'CurrentUser\Trust' }
)
$out = @()
foreach ($store in $stores) {
    try {
        Get-ChildItem $store.path -ErrorAction Stop | ForEach-Object {
            $out += [pscustomobject]@{
                store      = $store.name
                thumbprint = [string]$_.Thumbprint
                subject    = [string]$_.Subject
                issuer     = [string]$_.Issuer
                not_after  = $_.NotAfter.ToString('o')
            }
        }
    } catch { }
}
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""


def _finding(store: str, thumbprint: str, subject: str, *, removed: bool = False) -> RawFinding:
    trusted = store in TRUST_STORES
    label = subject or thumbprint
    if removed:
        return RawFinding(
            module=MODULE,
            title=f"Certificate removed from {store}: {label[:80]}",
            description=(
                "A certificate that was previously present is no longer in this store. "
                "This can be normal cleanup or an administrator change; it is recorded for the timeline."
            ),
            severity="info",
            dedupe_key=make_dedupe_key(MODULE, f"{store}:{thumbprint}", "removed"),
            evidence={"store": store, "thumbprint": thumbprint, "subject": subject, "removed": True},
            entity_ref=thumbprint,
            guidance_key="certificate_store",
        )
    return RawFinding(
        module=MODULE,
        title=f"New certificate in {store}: {label[:80]}",
        description=(
            "A new certificate appeared in a Windows trust store. A new root or CA can be a "
            "corporate proxy, a legitimate vendor change, or a man-in-the-middle. Check the "
            "issuer and whether you expected it."
        ),
        severity="medium" if trusted else "low",
        dedupe_key=make_dedupe_key(MODULE, f"{store}:{thumbprint}", "added"),
        evidence={"store": store, "thumbprint": thumbprint, "subject": subject, "removed": False},
        entity_ref=thumbprint,
        guidance_key="certificate_store",
    )


def sync(
    conn: Any, entries: list[dict[str, Any]], *, now: str | None = None
) -> tuple[int, list[RawFinding]]:
    timestamp = now or utcnow()
    known_stores = {
        str(row["store"]) for row in conn.execute("SELECT DISTINCT store FROM certificates")
    }
    deduped: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in entries:
        store = str(entry.get("store") or "")
        thumbprint = str(entry.get("thumbprint") or "").upper()
        if store and thumbprint:
            deduped[(store, thumbprint)] = entry
    existing = {
        (str(row["store"]), str(row["thumbprint"])): row
        for row in conn.execute(
            "SELECT store, thumbprint, subject, present FROM certificates"
        )
    }
    findings: list[RawFinding] = []
    seen: set[tuple[str, str]] = set()

    for key, entry in deduped.items():
        store, thumbprint = key
        first_read_of_store = store not in known_stores
        seen.add(key)
        subject = str(entry.get("subject") or "")
        issuer = str(entry.get("issuer") or "")
        not_after = str(entry.get("not_after") or "") or None
        previous = existing.get(key)
        if previous is None:
            if not first_read_of_store:
                findings.append(_finding(store, thumbprint, subject))
            conn.execute(
                "INSERT INTO certificates (store, thumbprint, subject, issuer, not_after,"
                " first_seen, last_seen, present, baseline)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (
                    store,
                    thumbprint,
                    subject,
                    issuer,
                    not_after,
                    timestamp,
                    timestamp,
                    1 if first_read_of_store else 0,
                ),
            )
        else:
            conn.execute(
                "UPDATE certificates SET subject = ?, issuer = ?, not_after = ?,"
                " last_seen = ?, present = 1 WHERE store = ? AND thumbprint = ?",
                (subject, issuer, not_after, timestamp, store, thumbprint),
            )

    for key, row in existing.items():
        if key in seen or not row["present"]:
            continue
        conn.execute(
            "UPDATE certificates SET present = 0, last_seen = ?"
            " WHERE store = ? AND thumbprint = ?",
            (timestamp, key[0], key[1]),
        )
        if key[0] in known_stores:
            findings.append(
                _finding(
                    key[0],
                    key[1],
                    str(row["subject"] or ""),
                    removed=True,
                )
            )

    return len(seen), findings


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    result = CollectorResult()
    ctx.advance(1, 2, "Reading Windows certificate stores")
    raw = ctx.run_powershell(_SCRIPT) if ctx.run_powershell else None
    if not raw or not raw.strip():
        result.unavailable.append("Certificate stores (Get-ChildItem Cert: unavailable)")
        return result
    try:
        parsed = json.loads(raw.strip())
    except ValueError:
        result.unavailable.append("Certificate stores (unreadable PowerShell output)")
        return result
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        result.unavailable.append("Certificate stores (unexpected output shape)")
        return result

    ctx.advance(2, 2, "Diffing certificate stores")
    count, findings = sync(ctx.conn, [item for item in parsed if isinstance(item, dict)])
    result.items = count
    result.findings.extend(findings)
    result.notes.append(f"{count} certificate(s) across {len(ALL_STORES)} trust stores")
    return result


def rows(conn: Any, *, present_only: bool = False) -> list[Any]:
    sql = "SELECT * FROM certificates"
    if present_only:
        sql += " WHERE present = 1"
    sql += " ORDER BY present DESC, store, subject COLLATE NOCASE"
    return list(conn.execute(sql))


def stats(conn: Any) -> dict[str, int]:
    row = conn.execute(
        "SELECT COUNT(*) AS total, SUM(present) AS present FROM certificates"
    ).fetchone()
    return {"total": int(row["total"] or 0), "present": int(row["present"] or 0)}
