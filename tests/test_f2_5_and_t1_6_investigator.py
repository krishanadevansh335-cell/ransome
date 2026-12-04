"""F2.5 and T1.6 tests for incident_investigator: missing_evidence, confidence_cap, insufficient_evidence, and LLM triage paths."""

from __future__ import annotations

import os
import json
from io import BytesIO
from unittest.mock import patch

import pytest

from backend.incident_investigator import _default_openai_call, investigate_incident


def _offline_llm(_ctx):
    raise RuntimeError("offline")


def test_f2_5_empty_evidence_returns_insufficient_evidence_and_zero_confidence():
    res = investigate_incident({}, llm_client=_offline_llm)
    assert res["verdict"] == "insufficient_evidence"
    assert res["confidence_score"] == 0.0
    assert res["confidence_cap"] == 0.0
    assert res["ransomware_type"] == "INSUFFICIENT_EVIDENCE"
    fields = {item["field"]: item["reason"] for item in res["missing_evidence"]}
    assert set(fields.keys()) == {"filesystem", "processes", "network", "windows_event_logs", "trigger_event"}


def test_f2_5_partial_evidence_caps_confidence_and_reports_section_error_reasons():
    partial = {
        "filesystem": {"count": 15, "events": [{"file_path": "a.txt.locked"}]},
        "processes": {"error": "AccessDenied enumerating system PIDs"},
        "network": {"connections": []},
        "windows_event_logs": {"events": []},
        "correlations": {"correlated_pids": [101], "suspicious_processes": [{"pid": 101}]},
    }
    res_heur = investigate_incident(partial, llm_client=_offline_llm)
    assert res_heur["confidence_cap"] == 0.65  # 1 of 4 core sections present
    assert res_heur["confidence_score"] <= 0.65
    fields = {item["field"]: item["reason"] for item in res_heur["missing_evidence"]}
    assert "AccessDenied" in fields["processes"]
    assert "network" in fields and "windows_event_logs" in fields

    # Even if an LLM overstates confidence (0.98) on 1/4 partial evidence, cap holds deterministically
    res_llm = investigate_incident(
        partial,
        llm_client=lambda _c: {
            "verdict": "confirmed_ransomware",
            "confidence_score": 0.98,
            "severity": "critical",
            "attack_chain_summary": "Partial telemetry burst",
        },
    )
    assert res_llm["analysis_source"] == "llm"
    assert res_llm["confidence_score"] == 0.65


def test_t1_6_mocked_llm_and_heuristic_fallback_and_env_only_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        _default_openai_call({"filesystem_event_count": 0})

    bundle = {
        "filesystem": {"count": 12, "events": [{"file_path": "x.locked"}]},
        "processes": {"processes": [{"pid": 42, "cmdline": ["vssadmin", "delete", "shadows"]}]},
        "network": {"connections": [{"pid": 42, "raddr": "198.51.100.2:443"}]},
        "windows_event_logs": {"events": [{"event_id": 13}]},
        "correlations": {"correlated_pids": [42], "external_connections_count": 1},
    }

    # Mock urllib response via env key
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-dummy-not-real")
    fake_payload = json.dumps({
        "choices": [{
            "message": {
                "content": json.dumps({
                    "verdict": "confirmed_ransomware",
                    "confidence_score": 0.91,
                    "severity": "critical",
                    "attack_chain_summary": "vssadmin + external C2",
                    "mitre_techniques": [{"id": "T1490", "name": "Inhibit System Recovery"}],
                    "indicators_of_compromise": {"pids": [42]},
                    "recommended_containment": ["Isolate host"],
                    "confirmed_facts": ["vssadmin observed"],
                    "ai_hypotheses": [],
                })
            }
        }]
    }).encode("utf-8")

    class _FakeResp(BytesIO):
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.close()

    with patch("backend.incident_investigator.urllib.request.urlopen", return_value=_FakeResp(fake_payload)):
        res_llm = investigate_incident(bundle)
    assert res_llm["analysis_source"] == "llm"
    assert res_llm["verdict"] == "confirmed_ransomware"
    assert res_llm["confidence_score"] == 0.91

    # Heuristic fallback when urllib raises
    with patch("backend.incident_investigator.urllib.request.urlopen", side_effect=OSError("network blocked")):
        res_fb = investigate_incident(bundle)
    assert res_fb["analysis_source"] == "heuristic_fallback"
    assert res_fb["verdict"] in ("confirmed_ransomware", "suspicious_activity")


@pytest.mark.live
@pytest.mark.skipif(not os.getenv("OPENAI_API_KEY"), reason="OPENAI_API_KEY not set for live LLM test")
def test_t1_6_live_openai_investigation():
    bundle = {
        "filesystem": {"count": 15, "events": [{"file_path": "doc.locked"}]},
        "processes": {"processes": [{"pid": 9001, "cmdline": ["vssadmin.exe", "delete", "shadows"]}]},
        "network": {"connections": [{"pid": 9001, "raddr": "198.51.100.55:443"}]},
        "windows_event_logs": {"events": [{"event_id": 13}]},
        "correlations": {"correlated_pids": [9001], "external_connections_count": 1},
    }
    res = investigate_incident(bundle)
    assert res["analysis_source"] == "llm"
    assert res["verdict"] in ("confirmed_ransomware", "suspicious_activity", "false_positive")
