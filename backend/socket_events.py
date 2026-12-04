"""Socket.IO event broadcaster for live telemetry."""

import logging
import os

from flask_socketio import SocketIO, emit

logger = logging.getLogger(__name__)
_default_origins = [
    o.strip()
    for o in os.getenv(
        "ARGUS_CORS_ORIGINS",
        "http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174",
    ).split(",")
    if o.strip()
] or ["http://localhost:5173", "http://localhost:5174"]
socketio = SocketIO(cors_allowed_origins=_default_origins, async_mode="threading")


@socketio.on("connect")
def handle_connect():
    emit("connected", {"status": "connected", "message": "Real-time socket channel established"})


@socketio.on("disconnect")
def handle_disconnect():
    logger.info("Client disconnected from real-time channel.")


def broadcast_filesystem_event(event_data: dict):
    raw_type = str(event_data.get("event_type") or event_data.get("type") or "MODIFIED").upper()
    if raw_type in ("MOVED", "MOVE", "RENAMED", "RENAME"):
        norm_type = "RENAMED"
    elif raw_type in ("CREATED", "CREATE"):
        norm_type = "CREATED"
    elif raw_type in ("DELETED", "DELETE"):
        norm_type = "DELETED"
    else:
        norm_type = "MODIFIED"

    source_path = event_data.get("source_path") or event_data.get("src_path")
    dest_path = event_data.get("destination_path") or event_data.get("dest_path")
    file_name = event_data.get("file_name") or event_data.get("file")
    file_path = event_data.get("file_path") or event_data.get("path")

    event_payload = {
        "id": event_data.get("id"),
        "file_name": file_name,
        "file_path": file_path,
        "file": file_name,
        "path": file_path,
        "event_type": norm_type,
        "type": norm_type,
        "source_path": source_path,
        "src_path": source_path,
        "destination_path": dest_path,
        "dest_path": dest_path,
        "file_size": event_data.get("file_size", 0),
        "risk_score": event_data.get("risk_score", 0),
        "risk": event_data.get("risk", "safe"),
        "prediction": event_data.get("prediction", "SAFE"),
        "confidence": event_data.get("confidence", 0.0),
        "risk_level": event_data.get("risk_level", "LOW"),
        "timestamp": event_data.get("timestamp"),
        "time": event_data.get("time"),
        "monitoring_log_id": event_data.get("monitoring_log_id"),
    }

    payload = {
        "type": "filesystem_event",
        "event": event_payload,
        **event_payload,
    }
    try:
        socketio.emit("realtime_event", payload)
        socketio.emit("filesystem_event", payload)
    except Exception as err:
        logger.debug("Filesystem socket emit failed: %s", err)


def broadcast_prediction_event(prediction_data: dict):
    payload = {
        "type": "prediction",
        "prediction": prediction_data.get("prediction", prediction_data.get("classification", "SAFE")),
        "classification": prediction_data.get("classification", prediction_data.get("prediction", "SAFE")),
        "confidence": prediction_data.get("confidence"),
        "ransomware_probability": prediction_data.get("ransomware_probability"),
        "benign_probability": prediction_data.get("benign_probability"),
        "risk_level": prediction_data.get("risk_level", "LOW"),
        "risk_score": prediction_data.get("risk_score", 0),
        "decision": prediction_data.get("decision"),
        "model": prediction_data.get("model", "RandomForestClassifier"),
        "model_version": prediction_data.get("model_version", prediction_data.get("version", "1.0.0")),
        "threshold": prediction_data.get("threshold", 0.69),
        "model_accuracy": prediction_data.get("model_accuracy", 98.45),
        "inference_ms": prediction_data.get("inference_ms"),
        "timestamp": prediction_data.get("created_at") or prediction_data.get("timestamp"),
    }
    try:
        socketio.emit("realtime_event", payload)
        socketio.emit("prediction_event", payload)
    except Exception as err:
        logger.debug("Prediction socket emit failed: %s", err)


def broadcast_threat_alert(alert_data: dict):
    payload = {
        "type": "threat_detected",
        "alert_id": alert_data.get("alert_id"),
        "prediction": alert_data.get("prediction", "RANSOMWARE"),
        "classification": alert_data.get("prediction"),
        "confidence": alert_data.get("confidence"),
        "ransomware_probability": alert_data.get("ransomware_probability"),
        "severity": alert_data.get("severity", "INFO"),
        "risk_level": alert_data.get("risk_level", "LOW"),
        "risk_score": alert_data.get("risk_score", 0),
        "decision": alert_data.get("decision"),
        "title": alert_data.get("title"),
        "message": alert_data.get("message"),
        "recommended_action": alert_data.get("recommended_action"),
        "reasons": alert_data.get("reasons", []),
        "timestamp": alert_data.get("created_at") or alert_data.get("timestamp"),
    }
    try:
        socketio.emit("realtime_event", payload)
        socketio.emit("threat_alert", payload)
    except Exception as err:
        logger.debug("Threat socket emit failed: %s", err)

    # Trigger Native Windows Desktop Notification
    try:
        from backend.windows_notifications import windows_notification_service
        from backend.monitor import monitor_service
        pref = monitor_service.get_settings().get("notification_preference", "ALL")
        windows_notification_service.send_security_notification(payload, notification_preference=pref)
    except Exception as err:
        logger.debug("Windows desktop notification dispatch note: %s", err)


def broadcast_status_change(status_data: dict):
    payload = {
        "type": "status_change",
        "active": status_data.get("active", False),
        "monitored_directory": status_data.get("monitored_directory"),
        "status": status_data.get("status", "idle"),
    }
    try:
        socketio.emit("realtime_event", payload)
        socketio.emit("status_change", payload)
    except Exception as err:
        logger.debug("Status socket emit failed: %s", err)
