from datetime import datetime, timezone

def get_iso_timestamp():
    return datetime.now(timezone.utc).isoformat()

def get_demo_health():
    return {
        "status": "ok",
        "service": "ransomware-backend",
        "environment": "live",
        "monitoring": "live",
        "model": "RandomForestClassifier",
        "model_version": "1.0.0",
        "feature_count": 33,
        "threshold": 0.69
    }

def get_demo_monitoring_state():
    now = get_iso_timestamp()
    return {
        "source": "demo",
        "demo": True,
        "host": "DEMO-ENDPOINT-01",
        "status": "secure",
        "risk_score": 12,
        "confidence": 98.7,
        "stage": 0,
        "classification": "SAFE",
        "window_started_at": now,
        "last_updated_at": now
    }

def get_demo_events(limit=50):
    events = [
        {
            "id": "demo-event-001",
            "timestamp": get_iso_timestamp(),
            "time": "10:42:31.201",
            "type": "MODIFY",
            "file": "invoice.docx",
            "path": "C:\\Users\\Demo\\Documents\\invoice.docx",
            "risk": "safe",
            "risk_score": 8,
            "layer": "layer2"
        },
        {
            "id": "demo-event-002",
            "timestamp": get_iso_timestamp(),
            "time": "10:43:05.112",
            "type": "CREATE",
            "file": "presentation.pptx",
            "path": "C:\\Users\\Demo\\Documents\\presentation.pptx",
            "risk": "safe",
            "risk_score": 5,
            "layer": "layer2"
        },
        {
            "id": "demo-event-003",
            "timestamp": get_iso_timestamp(),
            "time": "10:44:18.890",
            "type": "READ",
            "file": "config.json",
            "path": "C:\\Users\\Demo\\Projects\\config.json",
            "risk": "safe",
            "risk_score": 2,
            "layer": "layer2"
        }
    ]
    return {
        "source": "demo",
        "demo": True,
        "events": events[:limit]
    }

def get_demo_metrics():
    return {
        "source": "demo",
        "demo": True,
        "window_seconds": 30,
        "metrics": [
            {"label": "File writes", "key": "file_writes", "value": 78},
            {"label": "File renames", "key": "file_renames", "value": 61},
            {"label": "File creation", "key": "file_creation", "value": 42},
            {"label": "Entropy change", "key": "entropy_change", "value": 72},
            {"label": "Process activity", "key": "process_activity", "value": 31}
        ]
    }

def get_demo_locations():
    return {
        "source": "demo",
        "demo": True,
        "locations": [
            {"name": "Documents", "value": 78, "label": "High activity", "state": "suspicious"},
            {"name": "Downloads", "value": 31, "label": "Low activity", "state": "safe"},
            {"name": "Desktop", "value": 44, "label": "Normal activity", "state": "safe"},
            {"name": "Projects", "value": 62, "label": "Elevated activity", "state": "suspicious"}
        ]
    }

def get_demo_prediction():
    return {
        "source": "demo",
        "demo": True,
        "classification": "SAFE",
        "confidence": 98.7,
        "risk_score": 12,
        "model": "DEMO-MODEL",
        "version": "demo-v1",
        "inference_ms": 18,
        "evidence": {
            "layer2": {"feature_count": 33, "events_observed": 7},
            "layer6a": {"vssadmin_detected": False, "vss_activity_detected": False},
            "layer6b": {"suspicious_activity": False, "files_touched": 0},
            "layer6c": {"combined_activity_detected": False}
        },
        "triage": {
            "ransomware_type": "Crypto-Ransomware",
            "confidence": 0.91,
            "matched_indicators": [
                "Demo indicator: elevated entropy and rapid rename burst simulation"
            ]
        },
        "created_at": get_iso_timestamp()
    }


def get_demo_triage_showcase():
    try:
        from backend.rulebook_engine import PHASED_RULEBOOKS
    except ImportError:
        from rulebook_engine import PHASED_RULEBOOKS
    return {
        "source": "demo",
        "demo": True,
        "types": [
            {
                "ransomware_type": rtype,
                "phases": phases,
            }
            for rtype, phases in PHASED_RULEBOOKS.items()
            if rtype != "INSUFFICIENT_EVIDENCE"
        ],
    }

DEMO_REPORTS = [
    {
        "id": "rpt-2026-001",
        "title": "Routine System Scan",
        "when": "2026-08-14 10:00 UTC",
        "tone": "low",
        "event_count": 142,
        "confidence": 99.4,
        "directory": "C:\\Users\\Demo\\Documents",
        "status": "PASSED"
    },
    {
        "id": "rpt-2026-002",
        "title": "Elevated Entropy Detection Test",
        "when": "2026-08-14 11:30 UTC",
        "tone": "medium",
        "event_count": 523,
        "confidence": 95.1,
        "directory": "C:\\Users\\Demo\\Downloads",
        "status": "REVIEWED"
    }
]

def get_demo_reports():
    return {
        "source": "demo",
        "demo": True,
        "reports": DEMO_REPORTS
    }

def get_demo_report_by_id(report_id):
    report = next((r for r in DEMO_REPORTS if r["id"] == report_id), None)
    if not report:
        report = {
            "id": report_id,
            "title": f"Report {report_id}",
            "when": get_iso_timestamp(),
            "tone": "low",
            "event_count": 50,
            "confidence": 98.0,
            "directory": "C:\\Users\\Demo\\System",
            "status": "DEMO DATA"
        }
    return {
        "source": "demo",
        "demo": True,
        "report": report,
        "evidence": {
            "summary": "Demo report evidence details",
            "risk_evaluation": "SAFE",
            "analyzed_files": 50
        }
    }

def demo_login(username, password):
    if password in ("WrongPassword123", "wrong_password", "invalid") or "non_existent" in str(username).lower():
        return {
            "source": "demo",
            "demo": True,
            "error": "Invalid credentials"
        }
    email = username if "@" in str(username) else f"{username}@ransomguard.ai"
    return {
        "source": "demo",
        "demo": True,
        "authenticated": True,
        "user": {
            "id": "usr-demo-01",
            "username": username or "demo_user",
            "email": email,
            "role": "analyst"
        },
        "token": "demo-jwt-stub-token"
    }

def get_demo_auth_me():
    return {
        "source": "demo",
        "demo": True,
        "authenticated": True,
        "user": {
            "id": "usr-demo-01",
            "username": "demo_user",
            "email": "demo@ransomguard.ai",
            "role": "analyst"
        }
    }

def demo_logout():
    return {
        "source": "demo",
        "demo": True,
        "authenticated": False,
        "message": "Logged out successfully"
    }
