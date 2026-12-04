"""Comprehensive unit & API tests for Stage 4 RunbookEngine (12 required cases)."""

from __future__ import annotations

import pytest

from backend.app import create_app
from backend.runbook_engine import RunbookEngine


@pytest.fixture
def engine():
    return RunbookEngine()


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_1_critical_ransomware_runbook_selection(engine):
    inv = {
        "verdict": "confirmed_ransomware",
        "severity": "critical",
        "confidence_score": 0.92,
        "indicators_of_compromise": {"pids": [4242]},
    }
    ex = engine.select_runbook(inv)
    assert ex["runbook_id"] == "ransomware_critical_containment"
    assert ex["status"] == "PENDING"


def test_2_suspicious_activity_triage_selection(engine):
    inv = {
        "verdict": "suspicious_activity",
        "severity": "medium",
        "confidence_score": 0.60,
        "indicators_of_compromise": {"pids": [100]},
    }
    ex = engine.select_runbook(inv)
    assert ex["runbook_id"] == "suspicious_activity_triage"


def test_3_insufficient_evidence_handling(engine):
    inv = {
        "verdict": "confirmed_ransomware",
        "severity": "critical",
        "confidence_score": 0.90,
        "indicators_of_compromise": {},
        "confirmed_facts": [],
    }
    ex = engine.select_runbook(inv)
    assert ex["runbook_id"] == "suspicious_activity_triage"


def test_4_invalid_input_handling(engine):
    with pytest.raises(ValueError):
        engine.select_runbook({})


def test_5_successful_execution(engine):
    ex = engine.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.5})
    res = engine.execute_runbook(ex["execution_id"])
    assert res["status"] == "COMPLETED"
    assert all(s["status"] == "COMPLETED" for s in res["steps"])


def test_6_failed_execution(engine):
    ex = engine.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.5})
    def boom(_ctx):
        raise RuntimeError("snapshot error")
    res = engine.execute_runbook(ex["execution_id"], handlers={"preserve_evidence": boom})
    assert res["status"] == "FAILED"
    assert res["steps"][0]["status"] == "FAILED"
    assert "snapshot error" in res["steps"][0]["error"]


def test_7_retry_handling(engine):
    ex = engine.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.5})
    engine.execute_runbook(ex["execution_id"], handlers={"preserve_evidence": lambda _c: (_ for _ in ()).throw(RuntimeError("transient"))})
    assert ex["status"] == "FAILED"
    res = engine.execute_runbook(ex["execution_id"])
    assert res["status"] == "COMPLETED"
    assert res["steps"][0]["attempts"] == 2


def test_8_duplicate_execution_prevention(engine):
    ex = engine.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.5})
    engine.execute_runbook(ex["execution_id"])
    with pytest.raises(RuntimeError):
        engine.execute_runbook(ex["execution_id"])


def test_9_state_transition_validation(engine):
    ex = engine.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.5})
    assert ex["status"] == "PENDING"
    res = engine.execute_runbook(ex["execution_id"])
    events = [e["event"] for e in res["audit_history"]]
    assert "runbook_selected" in events
    assert "execution_started" in events
    assert "execution_completed" in events


def test_10_execution_history_retrieval(engine):
    ex = engine.select_runbook({"verdict": "suspicious_activity", "severity": "medium", "confidence_score": 0.5})
    fetched = engine.get_execution(ex["execution_id"])
    assert fetched is not None
    assert fetched["execution_id"] == ex["execution_id"]


def test_11_api_endpoint_responses(client):
    sel = client.post("/api/runbooks/select", json={"verdict": "suspicious_activity", "severity": "medium"})
    assert sel.status_code == 200
    exec_id = sel.get_json()["execution_id"]

    exe = client.post(f"/api/runbooks/{exec_id}/execute", json={})
    assert exe.status_code == 200
    assert exe.get_json()["status"] == "COMPLETED"

    get_res = client.get(f"/api/runbooks/{exec_id}")
    assert get_res.status_code == 200
    assert get_res.get_json()["execution_id"] == exec_id


def test_12_non_destructive_execution_enforcement(engine):
    inv = {
        "verdict": "confirmed_ransomware",
        "severity": "critical",
        "confidence_score": 0.95,
        "indicators_of_compromise": {"pids": [4242]},
    }
    ex = engine.select_runbook(inv)
    res = engine.execute_runbook(ex["execution_id"])
    assert "recommend_isolation" in res["pending_approvals"]
    iso_step = [s for s in res["steps"] if s["step_id"] == "recommend_isolation"][0]
    assert iso_step["status"] == "AWAITING_APPROVAL"
    assert iso_step["output"]["pending_approval"] is True
    assert res["status"] == "AWAITING_APPROVAL"
