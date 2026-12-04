"""
Comprehensive 3-Run End-to-End Verification Suite for ARGUS (Stages 1 -> 8).

Run 1: True Positive Ransomware -> Full Containment & VERIFIED_RESOLVED
Run 2: True Positive + Heuristic Fallback + Respawn -> VERIFICATION_FAILED (Re-escalation)
Run 3: Benign Bulk File Activity -> Triage-Only Guardrail & Zero Containment
"""

from __future__ import annotations

import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from backend.app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def _proc(pid: int, ppid: int, name: str, exe: str, cmdline: list[str]):
    m = MagicMock()
    m.info = {
        "pid": pid,
        "ppid": ppid,
        "name": name,
        "exe": exe,
        "cmdline": cmdline,
        "create_time": 1700000000.0,
        "username": "analyst",
    }
    return m


def _conn(pid: int, raddr_ip: str, raddr_port: int):
    return SimpleNamespace(
        pid=pid,
        type=socket.SOCK_STREAM,
        laddr=SimpleNamespace(ip="10.0.0.5", port=51234),
        raddr=SimpleNamespace(ip=raddr_ip, port=raddr_port),
        status="ESTABLISHED",
    )


def test_run_1_true_positive_full_containment_and_verified_resolution(client, tmp_path):
    """Run 1: True Positive Ransomware -> Full Containment & VERIFIED_RESOLVED across Stages 1-8."""
    # Stage 1: Simulated .locked burst + ransom note in tmp_path
    locked_file = tmp_path / "finance.xlsx.locked"
    locked_file.write_text("encrypted-sim", encoding="utf-8")
    (tmp_path / "README_RESTORE.txt").write_text("ransom note sim", encoding="utf-8")
    fs_events = [
        {"pid": 4101, "file_path": str(locked_file), "event_type": "renamed", "timestamp": "2026-12-04T10:00:00Z"}
        for _ in range(15)
    ]

    # Stage 2: Evidence Collection & SHA-256 verification
    procs = [
        _proc(100, 1, "cmd.exe", "C:\\Windows\\System32\\cmd.exe", ["cmd.exe"]),
        _proc(4101, 100, "locksim.exe", "C:\\Temp\\locksim.exe", ["locksim.exe", "vssadmin delete shadows"]),
    ]
    with patch("backend.evidence_collector.psutil.process_iter", return_value=procs), patch(
        "backend.evidence_collector.psutil.net_connections", return_value=[_conn(4101, "198.51.100.10", 443)]
    ), patch("backend.evidence_collector.sys.platform", "linux"):
        ev_resp = client.post("/api/evidence/collect", json={"filesystem_events": fs_events, "target_pids": [4101]})
    assert ev_resp.status_code == 200
    bundle = ev_resp.get_json()
    raw_hash = bundle["sha256_integrity_hash"]
    assert len(raw_hash) == 64
    assert 4101 in bundle["correlations"]["correlated_pids"]

    # Stage 3: AI Investigation (Mocked LLM)
    mock_llm = lambda _ctx: {
        "verdict": "confirmed_ransomware",
        "confidence_score": 0.96,
        "severity": "critical",
        "attack_chain_summary": "locksim.exe spawned by cmd.exe encrypted 15 files and contacted 198.51.100.10:443.",
        "mitre_techniques": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
        "indicators_of_compromise": {"pids": [4101], "exe_paths": ["C:\\Temp\\locksim.exe"]},
        "recommended_containment": ["Isolate host", "Terminate PID 4101"],
        "confirmed_facts": ["15 renamed .locked files", "Outbound socket 198.51.100.10:443"],
        "ai_hypotheses": [],
    }
    with patch("backend.incident_investigator._default_openai_call", side_effect=mock_llm):
        inv_resp = client.post("/api/investigate", json={"evidence_bundle": bundle})
    assert inv_resp.status_code == 200
    inv = inv_resp.get_json()
    assert inv["verdict"] == "confirmed_ransomware"
    assert inv["severity"] == "critical"
    assert any(t["id"] == "T1486" for t in inv["mitre_techniques"])

    # Stage 4: Runbook Selection & Non-Destructive Execution
    rb_sel = client.post("/api/runbooks/select", json=inv).get_json()
    assert rb_sel["runbook_id"] == "ransomware_critical_containment"
    rb_exec = client.post(
        f"/api/runbooks/{rb_sel['execution_id']}/execute",
        json={"context": {"filesystem": bundle["filesystem"], "processes": bundle["processes"], "network": bundle["network"]}},
    ).get_json()
    assert rb_exec["status"] == "AWAITING_APPROVAL"
    assert "recommend_isolation" in rb_exec["pending_approvals"]

    # Stage 6: Incident Ticket Creation & Idempotent SQL Persistence Check
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    with patch("backend.incident_manager.get_db_connection", return_value=mock_conn):
        t_resp = client.post(
            "/api/incidents",
            json={
                "incident_id": "INC-RUN1-001",
                "severity": inv["severity"],
                "confidence": inv["confidence_score"],
                "affected_endpoints": [bundle["endpoint"]["hostname"]],
                "evidence_ref": bundle,
                "investigation_summary": inv,
                "runbook_execution": rb_exec,
            },
        )
        assert t_resp.status_code == 201
        inc_id = t_resp.get_json()["incident_id"]
        # Re-submit same incident_id -> idempotent ON DUPLICATE KEY UPDATE
        client.post(
            "/api/incidents",
            json={"incident_id": inc_id, "severity": inv["severity"], "confidence": inv["confidence_score"], "affected_endpoints": [bundle["endpoint"]["hostname"]]},
        )
    assert mock_cur.execute.call_count >= 2
    assert "ON DUPLICATE KEY UPDATE" in mock_cur.execute.call_args_list[0][0][0]

    # Stage 5: Approval Gate -> Blocked before approval, Dry-Run after approval
    act = client.post(
        "/api/responses/recommend",
        json={"incident_id": inc_id, "action_type": "isolate_host", "target": bundle["endpoint"]["hostname"], "dry_run": True},
    ).get_json()
    assert client.post(f"/api/responses/{act['action_id']}/execute").status_code == 403
    assert client.post(f"/api/responses/{act['action_id']}/approve", json={"approver": "soc_lead"}).status_code == 200
    exe = client.post(f"/api/responses/{act['action_id']}/execute").get_json()
    assert exe["execution_status"] == "EXECUTED"
    assert exe["execution_result"]["mode"] == "simulated_dry_run"

    # Stage 7: Independent Resolution Verification -> VERIFIED_RESOLVED
    ver = client.post(
        f"/api/incidents/{inc_id}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [], "post_containment_fs_events": []},
    ).get_json()
    assert ver["verification_status"] == "VERIFIED_RESOLVED"

    # Stage 8: Post-Incident Report Consolidation & Unmodified SHA-256 Check
    rep = client.get(f"/api/incidents/{inc_id}/report").get_json()
    assert rep["incident_id"] == inc_id
    assert rep["evidence"]["sha256_integrity_hash"] == raw_hash
    assert rep["resolution_verification"]["verification_status"] == "VERIFIED_RESOLVED"
    assert len(rep["approval_history"]) == 1


def test_run_2_heuristic_fallback_and_respawn_escalation(client, tmp_path):
    """Run 2: Heuristic Fallback + Child Respawn -> VERIFICATION_FAILED Escalation."""
    locked = tmp_path / "db.sqlite.locked"
    locked.write_text("sim", encoding="utf-8")
    fs_events = [{"pid": 5202, "file_path": str(locked), "event_type": "renamed"} for _ in range(12)]

    procs = [_proc(5202, 100, "crypt2.exe", "C:\\Temp\\crypt2.exe", ["crypt2.exe", "vssadmin delete shadows"])]
    with patch("backend.evidence_collector.psutil.process_iter", return_value=procs), patch(
        "backend.evidence_collector.psutil.net_connections", return_value=[_conn(5202, "203.0.113.5", 443)]
    ), patch("backend.evidence_collector.sys.platform", "linux"):
        bundle = client.post("/api/evidence/collect", json={"filesystem_events": fs_events, "target_pids": [5202]}).get_json()

    # Stage 3: LLM Unavailable -> Heuristic Fallback
    with patch("backend.incident_investigator._default_openai_call", side_effect=TimeoutError("LLM timeout")):
        inv = client.post("/api/investigate", json={"evidence_bundle": bundle}).get_json()
    assert inv["analysis_source"] == "heuristic_fallback"
    assert inv["verdict"] == "confirmed_ransomware"

    # Stage 4-6: Runbook, Ticket, Approval & Dry-Run
    rb_sel = client.post("/api/runbooks/select", json=inv).get_json()
    inc = client.post(
        "/api/incidents",
        json={"incident_id": "INC-RUN2-001", "severity": inv["severity"], "confidence": inv["confidence_score"], "affected_endpoints": ["WIN-02"], "evidence_ref": bundle, "investigation_summary": inv, "runbook_execution": rb_sel},
    ).get_json()
    act = client.post("/api/responses/recommend", json={"incident_id": inc["incident_id"], "action_type": "terminate_process", "target": "5202", "dry_run": True}).get_json()
    client.post(f"/api/responses/{act['action_id']}/approve", json={"approver": "analyst"})
    client.post(f"/api/responses/{act['action_id']}/execute")

    # Stage 7: Respawn detected -> VERIFICATION_FAILED
    ver = client.post(
        f"/api/incidents/{inc['incident_id']}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [5299], "post_containment_fs_events": [{"file_path": str(locked)}]},
    ).get_json()
    assert ver["verification_status"] == "VERIFICATION_FAILED"
    assert client.get(f"/api/incidents/{inc['incident_id']}").get_json()["status"] == "VERIFICATION_FAILED"

    # Stage 8: Report reflects failed verification
    rep = client.get(f"/api/incidents/{inc['incident_id']}/report").get_json()
    assert rep["resolution_verification"]["verification_status"] == "VERIFICATION_FAILED"


def test_run_3_benign_activity_triage_only_guardrail(client, tmp_path):
    """Run 3: Benign Bulk File Activity -> Triage-Only, Zero Containment."""
    doc = tmp_path / "notes.txt"
    doc.write_text("normal user document", encoding="utf-8")

    procs = [_proc(6303, 1, "7z.exe", "C:\\Program Files\\7-Zip\\7z.exe", ["7z.exe", "x", "archive.zip"])]
    with patch("backend.evidence_collector.psutil.process_iter", return_value=procs), patch(
        "backend.evidence_collector.psutil.net_connections", return_value=[]
    ), patch("backend.evidence_collector.sys.platform", "linux"):
        bundle = client.post("/api/evidence/collect", json={"filesystem_events": []}).get_json()

    with patch("backend.incident_investigator._default_openai_call", side_effect=RuntimeError("no key")):
        inv = client.post("/api/investigate", json={"evidence_bundle": bundle}).get_json()
    assert inv["verdict"] == "false_positive"
    assert inv["severity"] == "low"

    rb_sel = client.post("/api/runbooks/select", json=inv).get_json()
    assert rb_sel["runbook_id"] == "suspicious_activity_triage"
    rb_exec = client.post(f"/api/runbooks/{rb_sel['execution_id']}/execute", json={}).get_json()
    assert rb_exec["status"] == "COMPLETED"
    assert rb_exec["pending_approvals"] == []

    inc = client.post(
        "/api/incidents",
        json={"incident_id": "INC-RUN3-001", "severity": inv["severity"], "confidence": inv["confidence_score"], "affected_endpoints": ["WIN-03"], "evidence_ref": bundle, "investigation_summary": inv, "runbook_execution": rb_exec},
    ).get_json()
    assert inc["response_actions"] == []

    ver = client.post(
        f"/api/incidents/{inc['incident_id']}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [], "post_containment_fs_events": []},
    ).get_json()
    assert ver["verification_status"] == "VERIFIED_RESOLVED"

    rep = client.get(f"/api/incidents/{inc['incident_id']}/report").get_json()
    assert rep["containment_actions"] == []
    assert rep["evidence"]["sha256_integrity_hash"] == bundle["sha256_integrity_hash"]
