"""
End-to-End Pipeline Test Suite for ARGUS (Stages 1 -> 2 -> 3 -> 8).

Covers all currently implemented stages:
- Stage 1: Ransomware Detection (mocked/isolated in tmp_path, ml_model/ untouched)
- Stage 2: Additional Evidence Collection (POST /api/evidence/collect)
- Stage 3: AI-Powered Incident Investigation (POST /api/investigate, LLM + heuristic fallback)
- Stage 8: Post-Incident Report Generation (backend/report_generator.py)
- Stages 4-7: Marked as skipped until implemented in backend/
"""

from __future__ import annotations

import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from backend.app import create_app
from backend.incident_investigator import build_investigation_context, investigate_incident
from backend.report_generator import derive_incident_status, generate_behavioral_summary


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def _mock_processes():
    p_parent = MagicMock()
    p_parent.info = {
        "pid": 100,
        "ppid": 1,
        "name": "explorer.exe",
        "exe": "C:\\Windows\\explorer.exe",
        "cmdline": ["explorer.exe"],
        "create_time": 1700000000.0,
        "username": "analyst",
    }
    p_evil = MagicMock()
    p_evil.info = {
        "pid": 4242,
        "ppid": 100,
        "name": "ransom_sim.exe",
        "exe": "C:\\Temp\\ransom_sim.exe",
        "cmdline": ["ransom_sim.exe", "vssadmin delete shadows"],
        "create_time": 1700000010.0,
        "username": "analyst",
    }
    p_denied = MagicMock()
    type(p_denied).info = property(lambda self: (_ for _ in ()).throw(psutil.AccessDenied(pid=4)))
    return [p_parent, p_evil, p_denied]


def _mock_connections():
    return [
        SimpleNamespace(
            pid=4242,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="10.0.0.5", port=51234),
            raddr=SimpleNamespace(ip="198.51.100.42", port=443),
            status="ESTABLISHED",
        )
    ]


def test_full_argus_e2e_true_positive_flow(client, tmp_path):
    """Chain Stage 1 -> Stage 2 -> Stage 3 -> Stage 8 for a True Positive Ransomware scenario."""
    # Stage 1: Simulated ransomware file burst in isolated tmp_path
    target_file = tmp_path / "important.docx.locked"
    target_file.write_text("simulated encrypted content", encoding="utf-8")
    stage1_events = [
        {"pid": 4242, "file_path": str(target_file), "event_type": "renamed", "timestamp": "2026-12-04T10:00:00Z"}
        for _ in range(12)
    ]

    # Stage 2: Evidence Collection via POST /api/evidence/collect
    with patch("backend.evidence_collector.psutil.process_iter", return_value=_mock_processes()), patch(
        "backend.evidence_collector.psutil.net_connections", return_value=_mock_connections()
    ), patch("backend.evidence_collector.sys.platform", "linux"):
        resp2 = client.post(
            "/api/evidence/collect",
            json={"filesystem_events": stage1_events, "target_pids": [4242], "lookback_minutes": 15},
        )
    assert resp2.status_code == 200
    bundle = resp2.get_json()
    assert bundle["stage"] == "evidence_collection"
    assert bundle["endpoint"]["hostname"]
    assert 4242 in bundle["correlations"]["correlated_pids"]
    assert bundle["processes"]["children_by_ppid"]["100"] == [4242]
    assert bundle["windows_event_logs"]["status"] == "unavailable"

    # Stage 3 (Mocked LLM path)
    ctx = build_investigation_context(bundle)
    assert any(p["pid"] == 4242 for p in ctx["retained_processes"])
    mock_llm = lambda _c: {
        "verdict": "confirmed_ransomware",
        "confidence_score": 0.95,
        "severity": "critical",
        "attack_chain_summary": "ransom_sim.exe spawned from explorer.exe and renamed 12 files.",
        "mitre_techniques": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
        "indicators_of_compromise": {"pids": [4242], "exe_paths": ["C:\\Temp\\ransom_sim.exe"]},
        "recommended_containment": ["Isolate endpoint", "Terminate PID 4242"],
        "confirmed_facts": ["12 renamed files"],
        "ai_hypotheses": [],
    }
    inv_llm = investigate_incident(bundle, llm_client=mock_llm)
    assert inv_llm["analysis_source"] == "llm"
    assert inv_llm["verdict"] == "confirmed_ransomware"
    assert inv_llm["severity"] == "critical"

    # Stage 3 (Heuristic Fallback path via POST /api/investigate)
    with patch("backend.incident_investigator._default_openai_call", side_effect=RuntimeError("no key")):
        resp3 = client.post("/api/investigate", json={"evidence_bundle": bundle})
    assert resp3.status_code == 200
    inv_fallback = resp3.get_json()
    assert inv_fallback["analysis_source"] == "heuristic_fallback"
    assert inv_fallback["verdict"] == "confirmed_ransomware"

    # Stage 8: Report status & behavioral summary derivation
    status = derive_incident_status({"classification": "RANSOMWARE", "risk_score": 95})
    assert status == "RANSOMWARE DETECTED"
    summary = generate_behavioral_summary({"files_renamed": 12}, classification="RANSOMWARE", risk_level="CRITICAL")
    assert isinstance(summary, str) and len(summary) > 0


def test_full_argus_e2e_benign_flow(client):
    """Chain Stage 1 -> Stage 2 -> Stage 3 for a Benign/False Positive scenario."""
    with patch("backend.evidence_collector.psutil.process_iter", return_value=[]), patch(
        "backend.evidence_collector.psutil.net_connections", return_value=[]
    ), patch("backend.evidence_collector.sys.platform", "linux"):
        resp2 = client.post("/api/evidence/collect", json={"filesystem_events": []})
    assert resp2.status_code == 200
    bundle = resp2.get_json()

    with patch("backend.incident_investigator._default_openai_call", side_effect=RuntimeError("no key")):
        resp3 = client.post("/api/investigate", json={"evidence_bundle": bundle})
    assert resp3.status_code == 200
    inv = resp3.get_json()
    assert inv["verdict"] == "false_positive"
    assert inv["severity"] == "low"


@pytest.mark.skip(reason="Stages 4-7 (Runbook Engine, Human Approval, Ticket Lifecycle, Resolution Verification) are not yet implemented in backend/.")
def test_stages_4_to_7_pending_implementation():
    pass
