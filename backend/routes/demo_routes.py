"""
Backend Safe Demonstration Service for AI Ransomware Detection System.
Provides 5-phase behavioral escalation simulation using purely harmless test events.
"""

import time
import threading
import logging
from flask import Blueprint, jsonify
from datetime import datetime, timezone

try:
    from backend.socket_events import (
        broadcast_filesystem_event,
        broadcast_prediction_event,
        broadcast_threat_alert,
        broadcast_status_change
    )
    from backend.database import get_db_connection
except ImportError:
    from socket_events import (
        broadcast_filesystem_event,
        broadcast_prediction_event,
        broadcast_threat_alert,
        broadcast_status_change
    )
    from database import get_db_connection

logger = logging.getLogger(__name__)

demo_bp = Blueprint('demo', __name__)

DEMO_STATE = {
    "running": False,
    "current_phase": 0,
    "lock": threading.Lock()
}

DEMO_PHASES = [
    {
        "phase": 1,
        "name": "Phase 1: Normal filesystem activity",
        "event_type": "MODIFY",
        "file_name": "quarterly_invoice.docx",
        "file_path": "C:\\Users\\Demo\\Documents\\quarterly_invoice.docx",
        "prediction": "SAFE",
        "classification": "SAFE",
        "confidence": 98.7,
        "risk_level": "LOW",
        "risk_score": 12,
        "model": "DEMO",
        "model_version": "DEMO-1.0",
        "description": "Baseline normal file editing activity"
    },
    {
        "phase": 2,
        "name": "Phase 2: Increased file modification activity",
        "event_type": "CREATE",
        "file_name": "temp_draft_cache.tmp",
        "file_path": "C:\\Users\\Demo\\AppData\\Local\\Temp\\temp_draft_cache.tmp",
        "prediction": "SAFE",
        "classification": "ELEVATED",
        "confidence": 96.8,
        "risk_level": "LOW",
        "risk_score": 35,
        "model": "DEMO",
        "model_version": "DEMO-1.0",
        "description": "Elevated document modifications observed"
    },
    {
        "phase": 3,
        "name": "Phase 3: Rapid file modifications",
        "event_type": "MODIFY",
        "file_name": "project_archive_vol1.dat",
        "file_path": "C:\\Users\\Demo\\Projects\\project_archive_vol1.dat",
        "prediction": "SUSPICIOUS",
        "classification": "SUSPICIOUS",
        "confidence": 91.3,
        "risk_level": "MEDIUM",
        "risk_score": 58,
        "model": "DEMO",
        "model_version": "DEMO-1.0",
        "description": "High-frequency file content modifications detected"
    },
    {
        "phase": 4,
        "name": "Phase 4: Rapid rename activity",
        "event_type": "MOVED",
        "file_name": "financial_records.xlsx.locked",
        "file_path": "C:\\Users\\Demo\\Documents\\financial_records.xlsx.locked",
        "prediction": "HIGH RISK",
        "classification": "SUSPICIOUS",
        "confidence": 88.6,
        "risk_level": "HIGH",
        "risk_score": 78,
        "model": "DEMO",
        "model_version": "DEMO-1.0",
        "description": "Rapid bulk extension renaming sequence detected"
    },
    {
        "phase": 5,
        "name": "Phase 5: Simulated abnormal behavioral pattern",
        "event_type": "CREATE",
        "file_name": "READ_ME_NOW.txt",
        "file_path": "C:\\Users\\Demo\\Documents\\READ_ME_NOW.txt",
        "prediction": "RANSOMWARE",
        "classification": "RANSOMWARE",
        "confidence": 99.2,
        "risk_level": "CRITICAL",
        "risk_score": 94,
        "model": "DEMO",
        "model_version": "DEMO-1.0",
        "description": "High-entropy rapid transformation & note creation detected"
    }
]


def execute_demo_sequence():
    """Background thread safely iterating through demo escalation phases."""
    with DEMO_STATE["lock"]:
        DEMO_STATE["running"] = True
        DEMO_STATE["current_phase"] = 0

    try:
        for phase in DEMO_PHASES:
            with DEMO_STATE["lock"]:
                if not DEMO_STATE["running"]:
                    break
                DEMO_STATE["current_phase"] = phase["phase"]

            # Broadcast harmless filesystem event
            event_payload = {
                "file_name": phase["file_name"],
                "file_path": phase["file_path"],
                "event_type": phase["event_type"],
                "file_size": 1024 * phase["phase"],
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            broadcast_filesystem_event(event_payload)

            # Broadcast prediction
            pred_payload = {
                "prediction": phase["prediction"],
                "classification": phase["classification"],
                "confidence": phase["confidence"],
                "risk_level": phase["risk_level"],
                "risk_score": phase["risk_score"],
                "model": phase["model"],
                "model_version": phase["model_version"],
                "created_at": datetime.now(timezone.utc).isoformat()
            }
            broadcast_prediction_event(pred_payload)

            # Broadcast threat alert on Phase 5
            if phase["phase"] == 5:
                broadcast_threat_alert(pred_payload)

            # Record in MySQL database if available
            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO predictions
                    (prediction, confidence, risk_score, model_name, model_version, timestamp)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        phase["prediction"],
                        phase["confidence"],
                        phase["risk_score"],
                        phase["model"],
                        phase["model_version"],
                        datetime.now(timezone.utc)
                    )
                )
                conn.commit()
                cursor.close()
                conn.close()
            except Exception:
                pass

            time.sleep(1.5)

    finally:
        with DEMO_STATE["lock"]:
            DEMO_STATE["running"] = False


@demo_bp.route('/run', methods=['POST'])
@demo_bp.route('/start', methods=['POST'])
def start_demo():
    """Trigger the 5-phase safe ransomware behavior demonstration."""
    with DEMO_STATE["lock"]:
        if DEMO_STATE["running"]:
            return jsonify({
                "status": "running",
                "demo": True,
                "message": "Demo simulation is already running",
                "phase": DEMO_STATE["current_phase"]
            }), 200

    thread = threading.Thread(target=execute_demo_sequence, daemon=True)
    thread.start()

    return jsonify({
        "status": "started",
        "demo": True,
        "model": "DEMO",
        "model_version": "DEMO-1.0",
        "message": "Safe detection demonstration sequence started"
    }), 200


@demo_bp.route('/stop', methods=['POST'])
@demo_bp.route('/reset', methods=['POST'])
def reset_demo():
    """Reset and stop the safe demo sequence."""
    with DEMO_STATE["lock"]:
        DEMO_STATE["running"] = False
        DEMO_STATE["current_phase"] = 0

    broadcast_status_change({"active": False, "status": "idle", "monitored_directory": "DEMO"})

    return jsonify({
        "status": "reset",
        "demo": True,
        "message": "Demo sequence stopped and reset cleanly"
    }), 200


@demo_bp.route('/status', methods=['GET'])
def get_demo_status():
    """Get current demo state."""
    with DEMO_STATE["lock"]:
        return jsonify({
            "demo": True,
            "running": DEMO_STATE["running"],
            "current_phase": DEMO_STATE["current_phase"],
            "phases_total": 5,
            "model": "DEMO",
            "model_version": "DEMO-1.0"
        })
