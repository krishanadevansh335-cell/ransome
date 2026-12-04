"""Unit tests for 4-type TriageEngine, phased RulebookEngine, demo showcase, and report integration."""

from __future__ import annotations

from backend.demo_data import get_demo_prediction, get_demo_triage_showcase
from backend.report_generator import generate_post_incident_report
from backend.rulebook_engine import PHASED_RULEBOOKS, get_rulebook_for_type
from backend.triage_engine import RANSOMWARE_TYPES, classify_ransomware_type


def test_classify_crypto_ransomware():
    res = classify_ransomware_type(
        features={"average_entropy": 7.8, "maximum_entropy": 7.95, "files_renamed": 25, "renames_per_second": 2.0}
    )
    assert res["ransomware_type"] == "Crypto-Ransomware"
    assert res["confidence"] >= 0.70
    assert len(res["matched_indicators"]) >= 1


def test_classify_modern_double_extortion():
    res = classify_ransomware_type(
        features={"average_entropy": 5.0, "maximum_entropy": 6.0, "files_renamed": 2},
        evidence_bundle={
            "correlations": {"external_connections_count": 3},
            "processes": {"processes": [{"cmdline": ["rclone.exe", "copy", "C:\\Data", "remote:"]}]},
        },
    )
    assert res["ransomware_type"] == "Modern / Double Extortion"


def test_classify_raas():
    res = classify_ransomware_type(
        features={"average_entropy": 5.0, "maximum_entropy": 6.0, "unique_directories": 4},
        evidence_bundle={
            "processes": {"processes": [{"cmdline": ["vssadmin.exe", "delete", "shadows", "/all"]}]},
        },
    )
    assert res["ransomware_type"] == "RaaS"


def test_classify_locker_ransomware():
    res = classify_ransomware_type(
        features={"average_entropy": 4.0, "maximum_entropy": 5.0, "files_renamed": 0},
        evidence_bundle={
            "processes": {"processes": [{"cmdline": ["reg add HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"]}]},
            "windows_event_logs": {"events": [{"event_id": 13}]},
        },
    )
    assert res["ransomware_type"] == "Locker Ransomware"


def test_all_4_rulebooks_have_4_phases():
    for rtype in RANSOMWARE_TYPES:
        rb = get_rulebook_for_type(rtype)
        assert rb["ransomware_type"] == rtype
        assert set(rb["phases"].keys()) == {"Containment", "Isolation", "Recovery", "Reporting"}
        assert rtype in PHASED_RULEBOOKS


def test_demo_and_report_integration():
    pred = get_demo_prediction()
    assert pred["demo"] is True and pred["source"] == "demo"
    assert pred["triage"]["ransomware_type"] in RANSOMWARE_TYPES

    showcase = get_demo_triage_showcase()
    assert showcase["demo"] is True and showcase["source"] == "demo"
    assert len(showcase["types"]) == 4

    rep_empty = generate_post_incident_report(
        {
            "incident_id": "INC-TRIAGE-EMPTY",
            "investigation_summary": {"attack_chain_summary": "Crypto burst"},
            "evidence_ref": {},
        }
    )
    assert rep_empty["threat_classification"]["ransomware_type"] == "INSUFFICIENT_EVIDENCE"

    rep = generate_post_incident_report(
        {
            "incident_id": "INC-TRIAGE-1",
            "investigation_summary": {"attack_chain_summary": "Crypto burst"},
            "evidence_ref": {
                "correlations": {"external_connections_count": 2},
                "processes": {"processes": [{"cmdline": ["rclone.exe", "copy"]}]},
            },
        }
    )
    assert rep["threat_classification"]["ransomware_type"] in RANSOMWARE_TYPES
    assert "phases" in rep["response_rulebook"]


def test_live_monitor_and_stage3_6_include_4_type_triage():
    from unittest.mock import patch
    from backend.app import create_app
    from backend.incident_investigator import investigate_incident
    from backend.monitor import SystemMonitorService
    from backend.predict import prediction_service

    svc = SystemMonitorService(auto_collect_evidence=False)
    record = {
        "prediction": {"classification": "RANSOMWARE", "confidence": 92.0, "ransomware_probability": 0.92},
        "risk_decision": {"risk_score": 85.0, "risk_level": "CRITICAL", "decision": "CONTAIN_AND_ALERT"},
        "alert": {"performed": True, "severity": "CRITICAL", "title": "Ransomware"},
        "layer2": {"features": {"average_entropy": 7.85, "maximum_entropy": 7.98, "files_renamed": 20}},
        "timestamp": "2026-12-04T12:00:00Z",
    }
    with patch("backend.monitor.broadcast_prediction_event"), patch("backend.monitor.broadcast_threat_alert"):
        svc._publish_detection(record)

    assert svc.latest_triage["ransomware_type"] == "Crypto-Ransomware"
    assert svc.latest_rulebook["ransomware_type"] == "Crypto-Ransomware"

    with patch("backend.predict.get_db_connection", side_effect=ConnectionError("offline")), patch(
        "backend.monitor.monitor_service", svc
    ):
        latest = prediction_service.get_latest_prediction()
    assert latest["ransomware_type"] == "Crypto-Ransomware"
    assert "phases" in latest["rulebook"]

    inv = investigate_incident(
        {"correlations": {"external_connections_count": 2}, "processes": {"processes": []}},
        llm_client=lambda _c: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    assert inv["ransomware_type"] == "Modern / Double Extortion"

    app = create_app()
    client = app.test_client()
    inc = client.post(
        "/api/incidents",
        json={"severity": "critical", "confidence": 0.9, "affected_endpoints": ["WIN-01"], "investigation_summary": inv},
    ).get_json()
    assert inc["ransomware_type"] == "Modern / Double Extortion"
