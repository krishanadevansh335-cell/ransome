"""Realistic integration tests for ARGUS Stages 5-8 live verification."""

from __future__ import annotations

import hashlib
from unittest.mock import MagicMock, patch

import pytest

from backend.app import create_app
from backend.incident_manager import IncidentManager
from backend.report_generator import generate_post_incident_report


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_stage5_approval_rejection_and_dry_run_payload(client):
    rec = client.post(
        "/api/responses/recommend",
        json={"incident_id": "INC-TEST01", "action_type": "terminate_process", "target": "4242", "dry_run": True},
    ).get_json()
    aid = rec["action_id"]

    # Blocked while PENDING_APPROVAL
    assert client.post(f"/api/responses/{aid}/execute").status_code == 403

    # Rejection prevents execution
    rec2 = client.post(
        "/api/responses/recommend",
        json={"incident_id": "INC-TEST01", "action_type": "isolate_host", "target": "WIN-01", "dry_run": True},
    ).get_json()
    aid2 = rec2["action_id"]
    rej = client.post(f"/api/responses/{aid2}/reject", json={"approver": "soc_lead", "reason": "False alarm"})
    assert rej.status_code == 200
    assert rej.get_json()["approval_status"] == "REJECTED"
    assert client.post(f"/api/responses/{aid2}/execute").status_code == 403

    # Approval triggers dry-run payload
    app_res = client.post(f"/api/responses/{aid}/approve", json={"approver": "soc_lead"})
    assert app_res.status_code == 200
    exe_res = client.post(f"/api/responses/{aid}/execute").get_json()
    assert exe_res["execution_status"] == "EXECUTED"
    assert exe_res["execution_result"]["mode"] == "simulated_dry_run"
    assert "taskkill /PID 4242 /F" in exe_res["execution_result"]["planned_command"]


def test_stage6_mysql_persistence_sql_layer():
    mock_conn = MagicMock()
    mock_cursor = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    mgr = IncidentManager()
    with patch("backend.incident_manager.get_db_connection", return_value=mock_conn):
        t1 = mgr.create_incident(
            incident_id="INC-MYSQL01",
            severity="critical",
            confidence=0.95,
            affected_endpoints=["WIN-01"],
        )
        t2 = mgr.update_status("INC-MYSQL01", "VERIFIED_RESOLVED")

    assert t1["incident_id"] == "INC-MYSQL01"
    assert t2["status"] == "VERIFIED_RESOLVED"
    assert mock_cursor.execute.call_count == 2
    assert "ON DUPLICATE KEY UPDATE" in mock_cursor.execute.call_args_list[0][0][0]


def test_stage7_independent_verification_scenarios(client):
    inc = client.post(
        "/api/incidents",
        json={"severity": "critical", "confidence": 0.9, "affected_endpoints": ["WIN-01"]},
    ).get_json()
    inc_id = inc["incident_id"]

    # Scenario A: Resolved
    res_a = client.post(
        f"/api/incidents/{inc_id}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [], "post_containment_fs_events": []},
    ).get_json()
    assert res_a["verification_status"] == "VERIFIED_RESOLVED"

    # Scenario B: Incomplete containment / respawn
    res_b = client.post(
        f"/api/incidents/{inc_id}/verify",
        json={
            "containment_confirmed": True,
            "active_malicious_pids": [5150],
            "post_containment_fs_events": [{"file_path": "C:\\Temp\\a.locked"}],
        },
    ).get_json()
    assert res_b["verification_status"] == "VERIFICATION_FAILED"


def test_stage8_report_preserves_sha256_evidence_hash():
    raw_hash = hashlib.sha256(b"raw_evidence_bytes").hexdigest()
    ticket = {
        "incident_id": "INC-REP01",
        "created_at": "2026-12-04T10:00:00Z",
        "affected_endpoints": ["WIN-01"],
        "evidence_ref": {"collected_at": "2026-12-04T10:00:01Z", "sha256_integrity_hash": raw_hash},
        "investigation_summary": {"attack_chain_summary": "Ransomware confirmed", "recommended_containment": ["Isolate"]},
        "approval_history": [{"decision": "APPROVED", "actor": "soc_lead"}],
        "response_actions": [{"action_type": "isolate_host", "execution_status": "EXECUTED"}],
        "verification_result": {"verification_status": "VERIFIED_RESOLVED", "verified_at": "2026-12-04T10:05:00Z"},
    }
    report = generate_post_incident_report(ticket)
    assert report["evidence"]["sha256_integrity_hash"] == raw_hash
    assert report["resolution_verification"]["verification_status"] == "VERIFIED_RESOLVED"
    assert len(report["approval_history"]) == 1
