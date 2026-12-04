"""Tests for Gaps 1-4: Auto Stage 1->2 trigger, Stage 6 durability, Stage 4<->5 sync, and Layer 6A/6B."""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

import pytest

from backend.app import create_app
from backend.incident_manager import IncidentManager, PersistenceError, incident_manager
from backend.monitor import SystemMonitorService
from backend.runbook_engine import runbook_engine


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_gap1_stage1_auto_triggers_stage2_with_cooldown():
    svc = SystemMonitorService(auto_collect_evidence=True)
    svc.monitored_directory = "C:\\Temp\\watch"
    record = {
        "prediction": {"classification": "RANSOMWARE"},
        "alert": {"severity": "CRITICAL"},
    }
    with patch("backend.evidence_collector.evidence_collector.collect_evidence_bundle") as mock_col, patch(
        "backend.socket_events.socketio.emit"
    ):
        mock_col.return_value = {"sha256_integrity_hash": "abc123", "collected_at": "2026-12-04T10:00:00Z"}
        svc._trigger_stage2_evidence_async(record)
        svc._trigger_stage2_evidence_async(record)  # Should be deduplicated by cooldown
        time.sleep(0.15)
        assert mock_col.call_count == 1
        assert svc.latest_evidence_bundle["sha256_integrity_hash"] == "abc123"


def test_gap2_stage6_explicit_durability_and_strict_503(client):
    # Memory fallback flags durable=False
    with patch("backend.incident_manager.get_db_connection", side_effect=ConnectionError("DB down")):
        resp = client.post("/api/incidents", json={"severity": "high", "confidence": 0.8, "affected_endpoints": ["WIN-01"]})
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["persistence_backend"] == "memory_fallback"
    assert data["durable"] is False
    assert "persistence_warning" in data

    # strict_persistence=True returns HTTP 503
    orig = incident_manager.strict_persistence
    incident_manager.strict_persistence = True
    try:
        with patch("backend.incident_manager.get_db_connection", side_effect=ConnectionError("DB down")):
            resp503 = client.post("/api/incidents", json={"severity": "high", "confidence": 0.8, "affected_endpoints": ["WIN-01"]})
        assert resp503.status_code == 503
        assert resp503.get_json()["durable"] is False
    finally:
        incident_manager.strict_persistence = orig


def test_gap3_stage4_and_stage5_state_synchronization(client):
    inv = {"verdict": "confirmed_ransomware", "severity": "critical", "confidence_score": 0.95, "indicators_of_compromise": {"pids": [4242]}}
    rb = client.post("/api/runbooks/select", json=inv).get_json()
    exec_id = rb["execution_id"]

    ex_res = client.post(f"/api/runbooks/{exec_id}/execute", json={}).get_json()
    assert ex_res["status"] == "AWAITING_APPROVAL"

    act = client.post(
        "/api/responses/recommend",
        json={"incident_id": "INC-SYNC", "action_type": "isolate_host", "target": "WIN-SYNC", "execution_id": exec_id, "step_id": "recommend_isolation"},
    ).get_json()
    client.post(f"/api/responses/{act['action_id']}/approve", json={"approver": "soc_lead"})
    client.post(f"/api/responses/{act['action_id']}/execute")

    synced = runbook_engine.get_execution(exec_id)
    iso_step = [s for s in synced["steps"] if s["step_id"] == "recommend_isolation"][0]
    assert iso_step["status"] == "COMPLETED"
    assert synced["status"] == "COMPLETED"


def test_gap4_layer6a_and_layer6b_populated():
    svc = SystemMonitorService(auto_collect_evidence=False)
    svc.events_buffer.append({"file_path": "C:\\Temp\\_rg_decoy_test.txt", "event_type": "modified"})

    p_vss = MagicMock()
    p_vss.info = {"name": "vssadmin.exe", "exe": "C:\\Temp\\vssadmin.exe", "cmdline": ["vssadmin", "delete", "shadows"]}
    with patch("psutil.process_iter", return_value=[p_vss]):
        l6a = svc._collect_layer6a_signals()
    l6b = svc._collect_layer6b_signals({})

    assert l6a["vssadmin_detected"] is True
    assert l6a["suspicious_process_activity"] is True
    assert l6b["honeypot_activity_detected"] is True
    assert l6b["files_modified"] == 1
