"""Account hygiene: breach checks, password exposure, and CSV reuse analysis.

Hard rules enforced here:

* a password never leaves memory as anything but a 5-character SHA-1 prefix,
* nothing derived from a password is written to SQLite, the log or a template,
* an imported CSV is parsed in memory and discarded; only counts are returned.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..intel.hibp import HIBP
from ..intel.pwned import PwnedPasswords
from ..security import secrets

MODULE = "accounts"

#: Header names that identify a password column in a password-manager export.
_PASSWORD_HEADERS = (
    "password",
    "passwort",
    "passwd",
    "mot de passe",
    "contrasena",
    "contraseña",
    "senha",
)

#: Cap on live Pwned Passwords lookups during one CSV import.
MAX_PWNED_LOOKUPS = 50


# --------------------------------------------------------------------------
# Email list
# --------------------------------------------------------------------------


def add_email(conn: Any, address: str) -> bool:
    address = address.strip().lower()
    if not address or "@" not in address or address.startswith("@") or address.endswith("@"):
        raise ValueError("that does not look like an email address")
    cursor = conn.execute(
        "INSERT INTO emails (address, added_at) VALUES (?, ?) ON CONFLICT(address) DO NOTHING",
        (address, utcnow()),
    )
    return cursor.rowcount > 0


def remove_email(conn: Any, address: str) -> None:
    conn.execute("DELETE FROM emails WHERE address = ?", (address.lower(),))
    conn.execute("DELETE FROM breaches WHERE email = ?", (address.lower(),))


def list_emails(conn: Any) -> list[Any]:
    return list(conn.execute("SELECT * FROM emails ORDER BY address"))


def breaches_for(conn: Any, email: str) -> list[Any]:
    return list(
        conn.execute(
            "SELECT * FROM breaches WHERE email = ? ORDER BY breach_date DESC, name",
            (email.lower(),),
        )
    )


# --------------------------------------------------------------------------
# Breach check job
# --------------------------------------------------------------------------


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: check every stored email against Have I Been Pwned."""
    result = CollectorResult()
    emails = list_emails(ctx.conn)
    if not emails:
        result.notes.append("No email addresses saved yet.")
        return result

    api_key = secrets.get_secret("hibp_api_key")
    client = HIBP(api_key)
    if not client.configured:
        result.unavailable.append("Have I Been Pwned: not configured (needs a paid API key)")
        result.notes.append(
            f"{len(emails)} address(es) saved. Breach checks need an HIBP key in Settings."
        )
        return result

    for index, row in enumerate(emails, start=1):
        email = str(row["address"])
        ctx.advance(index, len(emails), f"Checking {email}")
        breaches, error = client.breaches(email)
        if error:
            result.unavailable.append(f"{email}: {error}")
            continue

        checked_at = utcnow()
        ctx.conn.execute(
            "UPDATE emails SET last_checked = ?, breach_count = ? WHERE address = ?",
            (checked_at, len(breaches), email),
        )
        for breach in breaches:
            ctx.conn.execute(
                "INSERT INTO breaches (email, name, domain, breach_date, data_classes, pwn_count,"
                " checked_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(email, name) DO UPDATE SET domain = excluded.domain,"
                " breach_date = excluded.breach_date, data_classes = excluded.data_classes,"
                " pwn_count = excluded.pwn_count, checked_at = excluded.checked_at",
                (
                    email,
                    breach["name"],
                    breach["domain"],
                    breach["breach_date"],
                    json.dumps(breach["data_classes"]),
                    breach["pwn_count"],
                    checked_at,
                ),
            )
        if breaches:
            names = [breach["name"] for breach in breaches]
            password_leaked = any(
                any("password" in item.lower() for item in breach["data_classes"])
                for breach in breaches
            )
            result.findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"{email} appears in {len(breaches)} breach(es)",
                    description=(
                        "Known breaches: "
                        + ", ".join(names[:6])
                        + ("..." if len(names) > 6 else "")
                        + (
                            " Password data was included - change that password anywhere it is reused."
                            if password_leaked
                            else " No password data was reported in these breaches."
                        )
                    ),
                    severity="low",
                    dedupe_key=make_dedupe_key(MODULE, email, "breach"),
                    evidence={"email": email, "breaches": names[:15], "password_leaked": password_leaked},
                    entity_ref=email,
                    guidance_key="breach",
                )
            )
        result.items += 1

    result.notes.append(f"checked {len(emails)} address(es)")
    return result


# --------------------------------------------------------------------------
# Password checks (never stored)
# --------------------------------------------------------------------------


def check_password(password: str) -> tuple[int, str | None]:
    """Return ``(breach_count, error)`` for one password. Nothing is persisted."""
    if not password:
        return 0, "empty password"
    return PwnedPasswords().lookup(password)


# --------------------------------------------------------------------------
# CSV import: reuse detection, in memory only
# --------------------------------------------------------------------------


def _find_password_column(header: list[str]) -> int | None:
    for index, name in enumerate(header):
        normalised = name.strip().lower()
        if any(marker == normalised or marker in normalised for marker in _PASSWORD_HEADERS):
            return index
    return None


def _decode(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def analyze_csv(data: bytes, *, check_pwned: bool = False) -> dict[str, Any]:
    """Count reused passwords from a password-manager export.

    Returns counts only. The password strings live in a local dict that is
    dropped before returning; they are never included in the result.
    """
    text = _decode(data)
    if not text.strip():
        return {"error": "the file is empty"}

    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = ","

    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    try:
        header = next(reader)
    except StopIteration:
        return {"error": "the file is empty"}

    column = _find_password_column(header)
    if column is None:
        return {
            "error": "no password column found in the header row. Expected something like 'password'."
        }

    counts: dict[str, int] = {}
    rows = 0
    for row in reader:
        if len(row) <= column:
            continue
        value = row[column]
        if not value:
            continue
        rows += 1
        counts[value] = counts.get(value, 0) + 1

    unique = len(counts)
    reused = sum(1 for count in counts.values() if count > 1)
    accounts_sharing = sum(count for count in counts.values() if count > 1)
    summary: dict[str, Any] = {
        "rows": rows,
        "unique": unique,
        "reused_passwords": reused,
        "accounts_sharing": accounts_sharing,
        "checked_pwned": 0,
        "found_in_breaches": 0,
    }

    if check_pwned and unique and unique <= MAX_PWNED_LOOKUPS:
        client = PwnedPasswords()
        seen_prefixes: dict[str, dict[str, int]] = {}
        found = 0
        checked = 0
        for password in list(counts)[:MAX_PWNED_LOOKUPS]:
            prefix, suffix = client.digest(password)
            table = seen_prefixes.get(prefix)
            if table is None:
                try:
                    table = client.range_lookup(prefix)
                except RuntimeError:
                    table = {}
                seen_prefixes[prefix] = table
            checked += 1
            if table.get(suffix, 0) > 0:
                found += 1
        summary["checked_pwned"] = checked
        summary["found_in_breaches"] = found

    counts.clear()
    return summary


def stats(conn: Any) -> dict[str, int]:
    emails = conn.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
    breaches = conn.execute("SELECT COUNT(*) FROM breaches").fetchone()[0]
    exposed = conn.execute(
        "SELECT COUNT(DISTINCT email) FROM breaches"
    ).fetchone()[0]
    return {"emails": emails, "breaches": breaches, "exposed": exposed}
