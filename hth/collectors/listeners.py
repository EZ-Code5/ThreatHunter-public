"""Listening-port inventory for this PC.

The network scanner looks at *other* devices; this looks at what is accepting
connections here. That is how "something is listening on 4444" gets caught.

Classification is deliberately conservative:

* a Microsoft-signed system binary on a known or dynamic port is expected and silent,
* an unsigned or user-writable binary listening beyond loopback is a finding,
* a small set of classic backdoor ports is flagged even when the binary looks fine,
* a listener that was not there last scan is reported once, at Low.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.signatures import resolve as resolve_signatures
from .persistence.rules import is_system_path, is_user_writable

MODULE = "listeners"

#: Ports Windows or normal software bind. Anything here is "expected".
KNOWN_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    135: "RPC endpoint mapper",
    139: "NetBIOS session",
    443: "HTTPS",
    445: "SMB",
    515: "LPD printing",
    554: "RTSP",
    631: "IPP printing",
    1900: "SSDP",
    3389: "Remote Desktop",
    5040: "Connected Devices Platform",
    5353: "mDNS",
    5355: "LLMNR",
    5357: "WSD (web services on devices)",
    5900: "VNC",
    7680: "Delivery Optimization",
    8000: "HTTP alternate",
    8080: "HTTP alternate",
    8443: "HTTPS alternate",
    9100: "RAW printing",
}

#: Ports that show up in malware far more often than in normal software.
BACKDOOR_PORTS: frozenset[int] = frozenset({4444, 4445, 1337, 31337, 5555, 6667, 12345, 9001})

#: Windows allocates RPC and service ports from this range.
DYNAMIC_PORT_START = 49152

MAX_ROWS = 400
MAX_FINDINGS = 15

#: Files above this size are not hashed (an oversized binary is already unusual).
HASH_LIMIT = 32 * 1024 * 1024


def file_hash(path: str | None) -> str | None:
    if not path:
        return None
    try:
        candidate = Path(path)
        if not candidate.is_file() or candidate.stat().st_size > HASH_LIMIT:
            return None
        digest = hashlib.sha256()
        with candidate.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


@dataclass(slots=True)
class Listener:
    """One listening socket."""

    proto: str
    address: str
    port: int
    pid: int | None = None
    process: str | None = None
    exe: str | None = None
    sha256: str | None = None
    signer: str | None = None
    sig_status: str | None = None
    expected: bool = False
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def scope(self) -> str:
        try:
            address = ipaddress.ip_address(self.address.split("%")[0])
        except ValueError:
            return "lan"
        if address.is_loopback:
            return "loopback"
        return "lan"

    @property
    def exposed(self) -> bool:
        return self.scope == "lan"


def is_expected_port(port: int) -> bool:
    """Known service port, or inside the Windows dynamic range."""
    return port in KNOWN_PORTS or DYNAMIC_PORT_START <= port <= 65535


def collect() -> list[Listener]:
    """Every TCP socket in LISTEN state. Never raises."""
    listeners: list[Listener] = []
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.AccessDenied, OSError):
        return listeners

    for connection in connections:
        if connection.status != psutil.CONN_LISTEN:
            continue
        if not connection.laddr:
            continue
        address = str(connection.laddr.ip)
        port = int(connection.laddr.port)
        entry = Listener(proto="tcp", address=address, port=port, pid=connection.pid)
        try:
            if connection.pid:
                process = psutil.Process(connection.pid)
                entry.process = process.name()
                try:
                    entry.exe = process.exe()
                except (psutil.AccessDenied, OSError):
                    entry.exe = None
        except (psutil.Error, OSError):
            pass
        entry.expected = is_expected_port(port) and not is_user_writable(entry.exe)
        listeners.append(entry)
        if len(listeners) >= MAX_ROWS:
            break
    return listeners


def _notable(listener: Listener) -> list[tuple[str, str, str]]:
    """``(reason, title, why)`` for a listener worth mentioning."""
    reasons: list[tuple[str, str, str]] = []
    label = f"{listener.process or 'unknown process'} on port {listener.port}"

    if listener.port in BACKDOOR_PORTS:
        reasons.append(
            (
                "listener_backdoor_port",
                f"Listener on a classic backdoor port: {label}",
                "Ports such as 4444 and 31337 are common in remote-shell tools. "
                "Legitimate software does use them occasionally, so confirm the process.",
            )
        )

    if is_user_writable(listener.exe) and listener.exposed:
        reasons.append(
            (
                "listener_user_writable",
                f"Program in a user-writable folder is accepting network connections: {label}",
                "Anything a normal user can replace is now reachable from the network.",
            )
        )

    if (
        listener.exposed
        and listener.sig_status in {"unsigned", "invalid", "untrusted"}
        and not is_system_path(listener.exe)
        and not listener.expected
    ):
        reasons.append(
            (
                "listener_unsigned_exposed",
                f"Unsigned program listening on the network: {label}",
                "The binary has no valid publisher and is bound to a non-loopback address.",
            )
        )
    return reasons


def sync(
    ctx: CollectorContext, listeners: list[Listener], *, now: str | None = None
) -> tuple[list[RawFinding], int]:
    """Store the snapshot and return findings for anything notable or new."""
    timestamp = now or utcnow()
    findings: list[RawFinding] = []
    added = 0
    new_keys: set[tuple[str, str, int, str]] = set()
    # The first inventory is a baseline: reporting every socket as "new" on day
    # one would train the user to ignore the page. State-based findings (unsigned,
    # exposed, backdoor ports) still fire on the first run.
    is_baseline = ctx.conn.execute("SELECT 1 FROM listeners LIMIT 1").fetchone() is None

    paths = [listener.exe for listener in listeners if listener.exe]
    signatures = resolve_signatures(ctx.conn, paths, ctx.run_powershell)
    hash_cache: dict[str, str | None] = {}
    for listener in listeners:
        if listener.exe:
            info = signatures.get(listener.exe)
            if info is not None:
                listener.sig_status = info.status
                listener.signer = info.signer
            if listener.exe not in hash_cache:
                hash_cache[listener.exe] = file_hash(listener.exe)
            listener.sha256 = hash_cache[listener.exe]

    for listener in listeners:
        key_exe = listener.exe or f"pid:{listener.pid or 0}"
        key = (listener.proto, listener.address, listener.port, key_exe)
        existing = ctx.conn.execute(
            "SELECT id FROM listeners WHERE proto = ? AND address = ? AND port = ? AND exe = ?",
            key,
        ).fetchone()
        if existing is None:
            new_keys.add(key)
            added += 1
        ctx.conn.execute(
            "INSERT INTO listeners (proto, address, port, scope, pid, process, exe, sha256,"
            " signer, sig_status, expected, first_seen, last_seen)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(proto, address, port, exe) DO UPDATE SET"
            " scope = excluded.scope, pid = excluded.pid, process = excluded.process,"
            " sha256 = excluded.sha256, signer = excluded.signer,"
            " sig_status = excluded.sig_status, expected = excluded.expected,"
            " last_seen = excluded.last_seen",
            (
                listener.proto,
                listener.address,
                listener.port,
                listener.scope,
                listener.pid,
                listener.process,
                key_exe,
                listener.sha256,
                listener.signer,
                listener.sig_status,
                int(listener.expected),
                timestamp,
                timestamp,
            ),
        )

    seen: set[tuple[str, int, str]] = set()
    for listener in listeners:
        candidates = list(_notable(listener))
        key = (
            listener.proto,
            listener.address,
            listener.port,
            listener.exe or f"pid:{listener.pid or 0}",
        )
        if (
            not is_baseline
            and key in new_keys
            and listener.exposed
            and (listener.expected or listener.sig_status == "valid")
        ):
            candidates.append(
                (
                    "listener_new",
                    f"New listener reachable on the network: "
                    f"{listener.process or 'unknown'} on port {listener.port}",
                    "This socket was not accepting connections during the previous scan. "
                    "Normal after starting an app or a service; worth a look otherwise.",
                )
            )

        for reason, title, why in candidates:
            # IPv4 and IPv6 bindings of the same socket are one event, not two.
            fingerprint = (reason, listener.port, listener.exe or "")
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            findings.append(_finding(listener, reason, title, why))
            if len(findings) >= MAX_FINDINGS:
                return findings, added
    return findings, added


def _finding(listener: Listener, reason: str, title: str, why: str) -> RawFinding:
    return RawFinding(
        module=MODULE,
        title=title,
        description=why,
        severity="medium" if reason != "listener_new" else "low",
        dedupe_key=make_dedupe_key(
            MODULE, f"{listener.address}:{listener.port}:{listener.exe or listener.pid}", reason
        ),
        evidence={
            "address": listener.address,
            "port": listener.port,
            "scope": listener.scope,
            "process": listener.process,
            "pid": listener.pid,
            "path": listener.exe,
            "sha256": listener.sha256,
            "signer": listener.signer,
            "sig_status": listener.sig_status,
        },
        entity_ref=f"{listener.address}:{listener.port}",
        guidance_key=reason,
    )


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: snapshot listening sockets and flag the notable ones."""
    result = CollectorResult()
    ctx.advance(1, 3, "Enumerating listening sockets")
    listeners = collect()
    if not listeners:
        result.unavailable.append("Listening sockets (access denied or none found)")
        return result

    ctx.advance(2, 3, f"Checking {len(listeners)} listener(s)")
    findings, added = sync(ctx, listeners)
    ctx.advance(3, 3, "Recording results")

    result.findings.extend(findings)
    result.items = len(listeners)
    exposed = sum(1 for listener in listeners if listener.exposed)
    result.notes.append(
        f"{len(listeners)} listening socket(s), {exposed} reachable beyond loopback, "
        f"{added} new, {len(findings)} finding(s)"
    )
    ctx.note(f"listener inventory complete: {len(listeners)} sockets")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def rows(conn: Any, *, limit: int = 200) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM listeners ORDER BY scope DESC, expected ASC, port LIMIT ?", (limit,)
        )
    )


def stats(conn: Any) -> dict[str, int]:
    total = conn.execute("SELECT COUNT(*) FROM listeners").fetchone()[0]
    exposed = conn.execute("SELECT COUNT(*) FROM listeners WHERE scope = 'lan'").fetchone()[0]
    unexpected = conn.execute(
        "SELECT COUNT(*) FROM listeners WHERE expected = 0"
    ).fetchone()[0]
    unsigned = conn.execute(
        "SELECT COUNT(*) FROM listeners WHERE sig_status IN ('unsigned','invalid')"
    ).fetchone()[0]
    return {
        "total": total,
        "exposed": exposed,
        "unexpected": unexpected,
        "unsigned": unsigned,
    }
