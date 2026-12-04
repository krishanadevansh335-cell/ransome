import io
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.report_generator import report_generator, derive_incident_status, generate_behavioral_summary
from backend.routes.report_routes import report_bp
from flask import Flask

def test_incident_107_pdf_and_report_consistency():
    # Construct exact payload for incident 107 as observed during CashCat test
    incident_107_payload = {
        "id": 107,
        "prediction_id": 107,
        "prediction": "SAFE",
        "classification": "SAFE",
        "confidence": 50.2,
        "risk_score": 30.3,
        "risk_level": "GUARDED",
        "decision": "NO_RANSOMWARE_DECISION",
        "model_name": "RandomForestClassifier",
        "model_version": "1.0.0",
        "threshold": 0.69,
        "timestamp": "2026-08-24T14:30:00Z",
        "evidence_json": {
            "prediction": {
                "classification": "SAFE",
                "prediction": "SAFE",
                "confidence": 50.2,
                "ransomware_probability": 0.498,
                "benign_probability": 0.502,
                "threshold": 0.69,
                "model": "RandomForestClassifier",
                "version": "1.0.0"
            },
            "risk_decision": {
                "risk_score": 30.30,
                "risk_level": "GUARDED",
                "decision": "NO_RANSOMWARE_DECISION"
            },
            "alert": {
                "alert_id": "ALERT-RG-107",
                "severity": "WARNING",
                "risk_level": "GUARDED",
                "decision": "NO_RANSOMWARE_DECISION",
                "recommended_action": "MONITOR",
                "title": "Suspicious File Rename Sequence Observed",
                "message": "Rapid renaming of 100 files detected. Continued observation recommended."
            },
            "layer2": {
                "events_observed": 100,
                "total_events": 100,
                "features": {
                    "files_created": 0,
                    "files_modified": 0,
                    "files_deleted": 0,
                    "files_renamed": 100,
                    "events_per_second": 3.3333,
                    "renames_per_second": 3.3333,
                    "modifications_per_second": 0.0,
                    "unique_files_affected": 100,
                    "unique_extensions": 5,
                    "most_common_extension": ".encrypted",
                    "most_common_extension_count": 27,
                    "destructive_activity_ratio": 1.0,
                    "average_entropy": 3.17,
                    "maximum_entropy": 3.18
                }
            },
            "extra": {
                "monitored_directory": r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST",
                "window_event_count": 100,
                "window_log_ids": [1001, 1002, 1003, 1004, 1005]
            }
        },
        "timeline": [
            {
                "id": 1001,
                "event_type": "RENAMED",
                "source_path": r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST\RG_TEST_99.txt",
                "destination_path": r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST\RG_TEST_99.encrypted",
                "file_name": "RG_TEST_99.encrypted",
                "risk_score": 30,
                "status": "observed",
                "time": "14:30:01.100"
            },
            {
                "id": 1002,
                "event_type": "RENAMED",
                "source_path": r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST\RG_TEST_100.txt",
                "destination_path": r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST\RG_TEST_100.locked",
                "file_name": "RG_TEST_100.locked",
                "risk_score": 30,
                "status": "observed",
                "time": "14:30:01.200"
            }
        ]
    }

    # 1. Test build_report_data
    report = report_generator.build_report_data(incident_107_payload)
    print("Incident 107 Normalized Report:")
    print("  id:", report.get("id"))
    print("  incident_status:", report.get("incident_status"))
    print("  classification:", report.get("classification"))
    print("  ransomware_probability:", report.get("ransomware_probability"))
    print("  confidence:", report.get("confidence"))
    print("  risk_score:", report.get("risk_score"))
    print("  risk_level:", report.get("risk_level"))
    print("  decision:", report.get("decision"))
    print("  alert_severity:", report.get("alert_severity"))
    print("  directory:", report.get("directory"))
    print("  event_count:", report.get("event_count"))
    print("  summary:", report.get("evidence", {}).get("summary"))

    assert report.get("incident_status") == "SUSPICIOUS ACTIVITY", f"Expected SUSPICIOUS ACTIVITY, got {report.get('incident_status')}"
    assert report.get("classification") == "SAFE", f"Expected SAFE, got {report.get('classification')}"
    assert abs(report.get("ransomware_probability") - 0.498) < 1e-3
    assert report.get("confidence") == 50.2
    assert report.get("risk_score") == 30.3
    assert report.get("risk_level") == "GUARDED"
    assert report.get("decision") == "NO_RANSOMWARE_DECISION"
    assert report.get("alert_severity") == "WARNING"
    assert report.get("directory") == r"C:\Users\aharnish\Downloads\RG_CASHCAT_TEST"
    assert report.get("event_count") == 100

    # Verify dynamic summary
    summary = report.get("evidence", {}).get("summary", "")
    assert "mass file renaming observed across 100 files" in summary
    assert "3.33 renames per second" in summary
    assert "Destructive activity ratio measured at 1.00" in summary
    assert "invoice.docx" not in summary

    # 2. Test generate_pdf
    pdf_bytes = report_generator.generate_pdf(report)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1000

    # Save PDF to disk for manual inspection
    out_pdf_path = os.path.join(os.path.dirname(__file__), "test_incident_107_report.pdf")
    with open(out_pdf_path, "wb") as f:
        f.write(pdf_bytes)
    print(f"\nSaved generated PDF to {out_pdf_path} ({len(pdf_bytes)} bytes)")

    # 3. Test Regressions
    # A) Benign SAFE incident
    safe_payload = {
        "id": 108,
        "prediction": "SAFE",
        "confidence": 99.0,
        "risk_score": 5.0,
        "risk_level": "LOW",
        "decision": "NO_RANSOMWARE_DECISION",
        "evidence_json": {
            "prediction": {"ransomware_probability": 0.01, "threshold": 0.69},
            "risk_decision": {"risk_score": 5.0, "risk_level": "LOW", "decision": "NO_RANSOMWARE_DECISION"},
            "alert": {"severity": "INFO", "recommended_action": "RECORD"}
        }
    }
    safe_report = report_generator.build_report_data(safe_payload)
    assert safe_report.get("incident_status") == "SYSTEM SECURE"
    safe_pdf = report_generator.generate_pdf(safe_report)
    assert safe_pdf.startswith(b"%PDF")

    # B) True Ransomware incident
    ransom_payload = {
        "id": 109,
        "prediction": "RANSOMWARE",
        "confidence": 99.2,
        "risk_score": 92.5,
        "risk_level": "CRITICAL",
        "decision": "CONTAIN_AND_ALERT",
        "evidence_json": {
            "prediction": {"ransomware_probability": 0.992, "threshold": 0.69},
            "risk_decision": {"risk_score": 92.5, "risk_level": "CRITICAL", "decision": "CONTAIN_AND_ALERT"},
            "alert": {"severity": "CRITICAL", "recommended_action": "ISOLATE"}
        }
    }
    ransom_report = report_generator.build_report_data(ransom_payload)
    assert ransom_report.get("incident_status") == "RANSOMWARE DETECTED"
    ransom_pdf = report_generator.generate_pdf(ransom_report)
    assert ransom_pdf.startswith(b"%PDF")

    # C) Partial/older record without fields
    empty_payload = {"id": 110}
    empty_report = report_generator.build_report_data(empty_payload)
    assert empty_report.get("directory") == "Unavailable"
    empty_pdf = report_generator.generate_pdf(empty_report)
    assert empty_pdf.startswith(b"%PDF")

    print("\nALL REPORTING AND PDF TESTS PASSED!")

if __name__ == "__main__":
    test_incident_107_pdf_and_report_consistency()
