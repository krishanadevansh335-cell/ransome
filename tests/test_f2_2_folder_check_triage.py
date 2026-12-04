"""F2.2 tests: FolderCheckSession Layer 6 signal collection, triage gating (>= GUARDED), and classification_basis."""

from __future__ import annotations

import os
import time
from unittest.mock import patch

from backend.app import create_app
from backend.detection_service import FolderCheckSession


def test_f2_2_guarded_triggers_triage_and_populates_signals_when_monitor_active(tmp_path):
    session = FolderCheckSession("qfc-test-guarded", str(tmp_path), duration_seconds=5.0)

    fake_result = {
        "events_observed": 25,
        "feature_count": 33,
        "features": {
            "average_entropy": 7.85,
            "maximum_entropy": 7.98,
            "files_renamed": 25,
            "renames_per_second": 5.0,
            "events_observed": 25,
        },
    }
    fake_record = {
        "prediction": {"performed": True, "classification": "SAFE", "confidence": 55.0},
        "risk_decision": {"risk_score": 42.0, "risk_level": "GUARDED", "decision": "MONITOR"},
        "alert": {"performed": False},
    }

    with patch.object(session.behavioral_window, "finalize", return_value=fake_result), patch(
        "backend.detection_service.UnifiedTelemetry"
    ) as mock_ut, patch("backend.monitor.monitor_service") as mock_mon:
        mock_ut.return_value.build_and_save_record.return_value = fake_record
        mock_mon.is_monitoring = True
        mock_mon._collect_layer6a_signals.return_value = {"vssadmin_detected": False, "vss_activity_detected": False, "suspicious_process_activity": True}
        mock_mon._collect_layer6b_signals.return_value = {"honeypot_activity_detected": True, "events_observed": 1}
        session._complete()

    data = session.to_dict()
    assert data["status"] == "COMPLETED"
    assert data["signals_available"]["layer2"] is True
    assert data["signals_available"]["monitor_running"] is True
    assert data["signals_available"]["layer6a"] is True
    assert data["signals_available"]["layer6b"] is True
    assert data["triage"] is not None
    assert data["triage"]["ransomware_type"] == "CRYPTO_RANSOMWARE"
    assert data["classification_basis"] == "live_events_and_layer6_telemetry"


def test_f2_2_respects_min_risk_level_threshold_and_low_skips_triage(tmp_path, monkeypatch):
    session = FolderCheckSession("qfc-test-low", str(tmp_path), duration_seconds=5.0)
    fake_result = {
        "events_observed": 2,
        "feature_count": 33,
        "features": {"average_entropy": 3.5, "files_modified": 2, "events_observed": 2},
    }
    fake_record = {
        "prediction": {"performed": True, "classification": "SAFE", "confidence": 92.0},
        "risk_decision": {"risk_score": 10.0, "risk_level": "LOW", "decision": "ALLOW"},
        "alert": {"performed": False},
    }

    with patch.object(session.behavioral_window, "finalize", return_value=fake_result), patch(
        "backend.detection_service.UnifiedTelemetry"
    ) as mock_ut:
        mock_ut.return_value.build_and_save_record.return_value = fake_record
        session._complete()

    data = session.to_dict()
    assert data["signals_available"]["layer2"] is True
    assert "triage" not in data
    assert data["classification_basis"] == "below_triage_risk_threshold"

    # Override threshold to HIGH -> GUARDED should skip triage
    monkeypatch.setenv("ARGUS_TRIAGE_MIN_RISK_LEVEL", "HIGH")
    session2 = FolderCheckSession("qfc-test-env-high", str(tmp_path), duration_seconds=5.0)
    fake_guarded = {
        "prediction": {"performed": True, "classification": "SAFE", "confidence": 60.0},
        "risk_decision": {"risk_score": 40.0, "risk_level": "GUARDED", "decision": "MONITOR"},
        "alert": {"performed": False},
    }
    with patch.object(session2.behavioral_window, "finalize", return_value=fake_result), patch(
        "backend.detection_service.UnifiedTelemetry"
    ) as mock_ut:
        mock_ut.return_value.build_and_save_record.return_value = fake_guarded
        session2._complete()
    assert "triage" not in session2.to_dict()
    assert session2.to_dict()["classification_basis"] == "below_triage_risk_threshold"


def test_f2_2_api_suspicious_burst_populates_triage_at_guarded(tmp_path):
    app = create_app()
    client = app.test_client()

    resp = client.post("/api/detection/folder/start", json={"directory": str(tmp_path), "duration_seconds": 5.0})
    assert resp.status_code == 202
    sid = resp.get_json()["session_id"]

    time.sleep(0.5)
    for i in range(25):
        p = tmp_path / f"f_{i}.txt"
        p.write_bytes(os.urandom(4096))
        p.rename(tmp_path / f"f_{i}.txt.locked")

    deadline = time.time() + 12.0
    final_data = None
    while time.time() < deadline:
        poll = client.get(f"/api/detection/folder/{sid}").get_json()
        if poll.get("status") not in ("STARTING", "OBSERVING"):
            final_data = poll
            break
        time.sleep(0.25)

    assert final_data is not None
    assert final_data["status"] == "COMPLETED"
    assert "signals_available" in final_data
    assert final_data["classification_basis"] is not None
    assert "triage" in final_data
    assert final_data["triage"]["label_version"] == "2.0"
