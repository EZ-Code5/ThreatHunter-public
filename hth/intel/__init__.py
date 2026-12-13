"""Threat-intel providers (hash lookups only - files are never uploaded).

Every provider is optional. A missing API key must degrade to
``status="not_configured"`` and never raise into the UI, so the file checker
still reports hashes, type and signature.
"""

from __future__ import annotations

from .base import HashIntel, ProviderError, RateLimiter, build_client, cache_get, cache_put
from .bazaar import MalwareBazaar
from .virustotal import VirusTotal

__all__ = [
    "HashIntel",
    "MalwareBazaar",
    "ProviderError",
    "RateLimiter",
    "VirusTotal",
    "build_client",
    "cache_get",
    "cache_put",
]
