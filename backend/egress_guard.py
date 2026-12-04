"""Central offline-mode & loopback-only egress guard for ARGUS."""

from __future__ import annotations

import os
from urllib.parse import urlparse

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class EgressBlockedError(RuntimeError):
    """Raised when an outbound non-loopback network call is attempted in offline mode."""


def is_offline_mode() -> bool:
    return os.getenv("ARGUS_OFFLINE_MODE", "true").strip().lower() not in ("0", "false", "no", "off")


def assert_loopback_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if is_offline_mode() and host not in LOOPBACK_HOSTS:
        raise EgressBlockedError(
            f"Outbound non-loopback call blocked in ARGUS_OFFLINE_MODE: {url!r}"
        )
    return url
