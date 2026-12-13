# Contributing to ThreatHunter

Local, defensive threat-hunting dashboard for one Windows 11 PC.

## Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-dev.txt
```

## Before you push

Run the full suite and the linter; both must be clean:

```powershell
python -m pytest -q
python -m ruff check hth tests
```

## Test rules

- Tests must be fully offline: no network calls, ever.
- Tests must not touch the real Windows registry or the real event log.
  Inject or monkeypatch every external source; use temp dirs for disk needs.

## Never commit

Machine state and secrets stay out of git:

- `hunter.db`
- `session.token`
- `LOCAL-NOTES.md`
- backups
- quarantine contents
- logs
- any secrets or tokens

## Change style

- Keep changes small and focused; one concern per commit.
- No big-bang refactors, especially in `hth/web/routes.py`.
- Update docs in the same commit when behaviour, paths, or defaults change.
- Read-only by default: never trigger hardening, updates, uninstalls, or
  quarantine restore from a build task.
