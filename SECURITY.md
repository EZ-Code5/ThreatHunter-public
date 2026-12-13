# Security policy

Home Threat Hunter is a personal, local defensive dashboard. It is **not an antivirus**, not a
certified audit tool, and is provided without warranty. Microsoft Defender should remain your
primary protection.

## Supported versions

The latest release on the default branch is supported. Older versions may not receive fixes.

## Reporting a vulnerability

Please do **not** open a public issue for a security vulnerability. Use GitHub's private
**Security advisories** feature for this repository (Security → Advisories → Report a
vulnerability).

Include:

- the version and Windows build
- a short description and reproduction steps
- the affected page, collector or endpoint
- any relevant log lines with secrets, tokens, IP addresses and hostnames redacted

Never attach `hunter.db`, `session.token`, backups, quarantine blobs, API keys, or screenshots
showing private network details.

There is no bug bounty and no guaranteed response time; this is a personal project.

## Scope

In scope: the FastAPI service, authentication/CSRF/Host handling, collectors, migrations,
privileged worker boundaries, and the local-only data model.

Out of scope: Microsoft Defender behaviour, Windows itself, third-party feeds/APIs, and damage
caused by changes the operator explicitly approved (winget update/uninstall, hardening, or
quarantine restore).
