"""Integration & E2E tests for ARGUS Stages 4-8 (Runbooks, Approval/Response, Incidents, Verification, Report)."""

from __future__ import annotations

import pytest

from backend.app import create_app
from backend.report_generator import generate_post_incident_report
from backend.runbook_engine import runbook_engine


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_stages_4_to_8_end_to_end(client):
    # Stage 4: Select runbook
    rb_resp = client.post(
        "/api/runbooks/select",
        json={
            "verdict": "confirmed_ransomware",
            "severity": "critical",
            "confidence_score": 0.95,
            "indicators_of_compromise": {"pids": [4242]},
        },
    )
    assert rb_resp.status_code == 200
    rb = rb_resp.get_json()
    assert rb["runbook_id"] == "ransomware_critical_containment"
    assert rb["status"] == "PENDING"

    # Update a runbook step
    updated_rb = runbook_engine.update_step(rb["execution_id"], "preserve_evidence", "COMPLETED", output="ok")
    assert updated_rb["status"] == "RUNNING"

    # Stage 6: Create persistent incident ticket
    inc_resp = client.post(
        "/api/incidents",
        json={
            "severity": "critical",
            "confidence": 0.95,
            "affected_endpoints": ["WIN-HOST-01"],
            "evidence_ref": {"collected_at": "2026-12-04T10:00:00Z"},
            "investigation_summary": {
                "attack_chain_summary": "evil.exe encrypted 12 files",
                "recommended_containment": ["Isolate host"],
            },
            "runbook_execution": updated_rb,
        },
    )
    assert inc_resp.status_code == 201
    ticket = inc_resp.get_json()
    inc_id = ticket["incident_id"]
    assert inc_id.startswith("INC-")

    # Stage 5: Recommend containment -> must block execution until approved
    rec_resp = client.post(
        "/api/responses/recommend",
        json={"incident_id": inc_id, "action_type": "isolate_host", "target": "WIN-HOST-01", "dry_run": True},
    )
    assert rec_resp.status_code == 200
    action_id = rec_resp.get_json()["action_id"]

    blocked_exec = client.post(f"/api/responses/{action_id}/execute")
    assert blocked_exec.status_code == 403

    # Approve & execute safely in dry_run mode
    app_resp = client.post(f"/api/responses/{action_id}/approve", json={"approver": "soc_lead"})
    assert app_resp.status_code == 200
    assert app_resp.get_json()["approval_status"] == "APPROVED"

    exec_resp = client.post(f"/api/responses/{action_id}/execute")
    assert exec_resp.status_code == 200
    assert exec_resp.get_json()["execution_status"] == "EXECUTED"
    assert exec_resp.get_json()["execution_result"]["mode"] == "simulated_dry_run"

    # Stage 7: Resolution verification (residual activity -> CONTAINED; clean -> RESOLVED)
    ver_contained = client.post(
        f"/api/incidents/{inc_id}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [4242], "post_containment_fs_events": []},
    )
    assert ver_contained.status_code == 200
    assert ver_contained.get_json()["verification_status"] == "VERIFICATION_FAILED"

    ver_resolved = client.post(
        f"/api/incidents/{inc_id}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [], "post_containment_fs_events": []},
    )
    assert ver_resolved.status_code == 200
    assert ver_resolved.get_json()["verification_status"] == "VERIFIED_RESOLVED"

    # Stage 8: Post-incident report
    report = generate_post_incident_report({**ticket, "verification_result": ver_resolved.get_json()})
    assert report["stage"] == "post_incident_report"
    assert report["incident_id"] == inc_id
    assert report["resolution_verification"]["verification_status"] == "VERIFIED_RESOLVED"
