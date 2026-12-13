"""Secret storage backed by Windows Credential Manager.

Rules enforced here:

* API keys never touch SQLite, the settings table or the log file.
* :func:`mask` is the only way a secret is ever rendered.
* Every function degrades gracefully when ``keyring`` has no usable backend
  (e.g. a CI container): the app then reports the source as "not configured"
  instead of crashing.
"""

from __future__ import annotations

import logging

SERVICE_NAME = "HomeThreatHunter"

# Known secret names used by the Settings page.
SECRET_KEYS: dict[str, str] = {
    "otx_api_key": "AlienVault OTX API key",
    "abusech_auth_key": "abuse.ch Auth-Key (ThreatFox / MalwareBazaar / Feodo)",
    "virustotal_api_key": "VirusTotal API key",
    "hibp_api_key": "Have I Been Pwned API key",
    "ai_api_key": "Local AI endpoint API key (optional)",
}

_log = logging.getLogger("hth.secrets")


def _keyring():
    try:
        import keyring
        from keyring.backends.fail import Keyring as FailKeyring
    except Exception:  # pragma: no cover - keyring always installed
        return None
    backend = keyring.get_keyring()
    if isinstance(backend, FailKeyring):
        return None
    return keyring


def available() -> bool:
    """True when a real credential backend is present."""
    return _keyring() is not None


def get_secret(name: str) -> str | None:
    """Read one secret; ``None`` when unset or unavailable."""
    backend = _keyring()
    if backend is None:
        return None
    try:
        value = backend.get_password(SERVICE_NAME, name)
    except Exception as exc:  # pragma: no cover - backend specific
        _log.debug("keyring read failed for %s: %s", name, type(exc).__name__)
        return None
    return value or None


def set_secret(name: str, value: str) -> bool:
    """Store/replace a secret. Empty value deletes it."""
    backend = _keyring()
    if backend is None:
        return False
    try:
        if value.strip():
            backend.set_password(SERVICE_NAME, name, value.strip())
        else:
            delete_secret(name)
        return True
    except Exception as exc:  # pragma: no cover - backend specific
        _log.warning("keyring write failed for %s: %s", name, type(exc).__name__)
        return False


def delete_secret(name: str) -> bool:
    backend = _keyring()
    if backend is None:
        return False
    try:
        backend.delete_password(SERVICE_NAME, name)
        return True
    except Exception:
        return False


def mask(value: str | None, *, keep: int = 4) -> str:
    """Render a secret safely: ``****abcd`` or ``not set``."""
    if not value:
        return "not set"
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * 8 + value[-keep:]


def describe_all() -> dict[str, dict[str, str]]:
    """Status for the Settings page - never includes the secret itself."""
    backend_ok = available()
    result: dict[str, dict[str, str]] = {}
    for name, label in SECRET_KEYS.items():
        value = get_secret(name)
        result[name] = {
            "label": label,
            "status": "set" if value else "not_configured",
            "masked": mask(value),
            "backend": "available" if backend_ok else "unavailable",
        }
    return result
