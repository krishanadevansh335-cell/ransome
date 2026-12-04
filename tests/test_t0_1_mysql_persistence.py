"""T0.1 tests: fail-fast ARGUS_REQUIRE_DB=1 startup and optional live MySQL round-trip."""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from backend.app import create_app
from backend.database import verify_db_connection
from backend.incident_manager import IncidentManager


def _live_mysql_available() -> bool:
    try:
        return verify_db_connection()
    except Exception:
        return False


def test_t0_1_fail_fast_when_require_db_and_unreachable(monkeypatch):
    monkeypatch.setenv("ARGUS_REQUIRE_DB", "1")
    with patch("backend.database.get_db_connection", side_effect=ConnectionError("MySQL down")):
        with pytest.raises(ConnectionError, match="MySQL down"):
            create_app()


@pytest.mark.skipif(not _live_mysql_available(), reason="Live MySQL server / argus credentials not configured")
def test_t0_1_live_mysql_incident_round_trip():
    mgr = IncidentManager(strict_persistence=True)
    ticket = mgr.create_incident(
        incident_id="INC-LIVE-T01",
        severity="high",
        confidence=0.88,
        affected_endpoints=["WIN-LIVE"],
    )
    assert ticket["durable"] is True
    assert ticket["persistence_backend"] == "mysql"

    mgr2 = IncidentManager(strict_persistence=True)
    loaded = mgr2.get_incident("INC-LIVE-T01")
    assert loaded is not None
    assert loaded["durable"] is True
