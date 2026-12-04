"""
Backend-only Supabase client wrapper for ARGUS.

Never import or expose SUPABASE_SERVICE_ROLE_KEY in frontend code.
"""

from __future__ import annotations

import os
from typing import Any, Optional

try:
    from supabase import Client, create_client
    HAS_SUPABASE = True
except ImportError:  # pragma: no cover
    Client = Any  # type: ignore
    create_client = None  # type: ignore
    HAS_SUPABASE = False


class SupabaseNotConfiguredError(RuntimeError):
    """Raised when SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY is missing."""


_client: Optional[Any] = None


def is_supabase_configured() -> bool:
    return bool(
        HAS_SUPABASE
        and (os.getenv("SUPABASE_URL") or "").strip()
        and (os.getenv("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
    )


def get_supabase_client() -> Any:
    global _client
    if _client is not None:
        return _client
    url = (os.getenv("SUPABASE_URL") or "").strip()
    key = (os.getenv("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
    if not HAS_SUPABASE:
        raise SupabaseNotConfiguredError("supabase Python package is not installed")
    if not url or not key:
        raise SupabaseNotConfiguredError("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set")
    _client = create_client(url, key)
    return _client
