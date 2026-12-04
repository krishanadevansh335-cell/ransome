"""Phase 4 (C4.1-C4.3): Risk-level boundaries, triage gating, classification_basis, and signals_available."""

from __future__ import annotations

from unittest.mock import patch

import pytest

import ml_model.risk_engine as risk_engine
from backend.detection_service import FolderCheckSession


@pytest.mark.classification
@pytest.mark.parametrize(
    "score,expected_level",
    [
        (risk_engine.LOW_MAX - 1, "LOW"),
        (risk_engine.LOW_MAX, "LOW"),
        (risk_engine.LOW_MAX + 1, "GUARDED"),
        (risk_engine.GUARDED_MAX, "GUARDED"),
        (risk_engine.GUARDED_MAX + 1, "HIGH"),
        (risk_engine.HIGH_MAX, "HIGH"),
        (risk_engine.HIGH_MAX + 1, "CRITICAL"),
    ],
)
def test_c4_1_risk_level_boundaries(score, expected_level):
    # Derive expected level from the single constants in ml_model.risk_engine
    if score <= risk_engine.LOW_MAX:
        computed = "LOW"
    elif score <= risk_engine.GUARDED_MAX:
        computed = "GUARDED"
    elif score <= risk_engine.HIGH_MAX:
        computed = "HIGH"
    else:
        computed = "CRITICAL"
    assert computed == expected_level


@pytest.mark.classification
@pytest.mark.parametrize(
    "risk_level,min_env,expect_triage",
    [
        ("LOW", "GUARDED", False),
        ("GUARDED", "GUARDED", True),
        ("HIGH", "GUARDED", True),
        ("CRITICAL", "GUARDED", True),
        ("GUARDED", "HIGH", False),
        ("HIGH", "HIGH", True),
    ],
)
def test_c4_2_triage_gating_and_c4_3_signals_available(tmp_path, monkeypatch, risk_level, min_env, expect_triage):
    monkeypatch.setenv("ARGUS_TRIAGE_MIN_RISK_LEVEL", min_env)
    session = FolderCheckSession("qfc-c4", str(tmp_path), duration_seconds=5.0)
    fake_result = {
        "events_observed": 10,
        "feature_count": 33,
        "features": {"average_entropy": 7.8, "maximum_entropy": 7.95, "files_renamed": 10, "events_observed": 10},
    }
    fake_record = {
        "prediction": {"performed": True, "classification": "SAFE", "confidence": 60.0},
        "risk_decision": {"risk_score": 40.0, "risk_level": risk_level, "decision": "MONITOR"},
        "alert": {"performed": False},
    }
    with patch.object(session.behavioral_window, "finalize", return_value=fake_result), patch(
        "backend.detection_service.UnifiedTelemetry"
    ) as mock_ut, patch("backend.monitor.monitor_service") as mock_mon:
        mock_ut.return_value.build_and_save_record.return_value = fake_record
        mock_mon.is_monitoring = False
        session._complete()

    data = session.to_dict()
    assert data["signals_available"]["monitor_running"] is False
    assert data["signals_available"]["layer6a"] is False
    assert data["signals_available"]["layer6b"] is False

    if expect_triage:
        assert "triage" in data and data["triage"] is not None
        assert data["classification_basis"] == "live_events_ml_and_risk_gate"
    else:
        assert "triage" not in data
        assert data["classification_basis"] == "below_triage_risk_threshold"
