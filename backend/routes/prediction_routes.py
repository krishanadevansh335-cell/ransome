"""Live prediction API routes backed by the locked Layer 3 model/results."""

from __future__ import annotations

import json
import logging

from flask import Blueprint, jsonify, request

try:
    from backend.database import get_db_connection
    from backend.predict import prediction_service
    from backend.model_metadata import MODEL_METADATA
except ImportError:
    from database import get_db_connection
    from predict import prediction_service
    from model_metadata import MODEL_METADATA

logger = logging.getLogger(__name__)
prediction_bp = Blueprint("prediction", __name__)


def _parse_json(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return {}


@prediction_bp.route("/latest", methods=["GET"])
def get_latest_prediction():
    return jsonify(prediction_service.get_latest_prediction())


@prediction_bp.route("/model", methods=["GET"])
def get_model_info():
    return jsonify(prediction_service.get_model_info())


@prediction_bp.route("/model/metadata", methods=["GET"])
@prediction_bp.route("/metadata", methods=["GET"])
def get_model_metadata():
    return jsonify({
        "status": "ok",
        **MODEL_METADATA
    }), 200



@prediction_bp.route("/predict", methods=["POST"])
def run_prediction():
    features = request.get_json(silent=True) or {}
    return jsonify(prediction_service.predict(features)), 200


@prediction_bp.route("/history", methods=["GET"])
def get_prediction_history():
    limit = min(max(request.args.get("limit", default=50, type=int), 1), 100)
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT p.id, p.prediction, p.confidence, p.risk_score,
                   p.model_name, p.model_version, p.evidence_json, p.timestamp,
                   m.file_name, m.file_path, m.event_type,
                   a.alert_id, a.severity, a.risk_level AS alert_risk_level,
                   a.recommended_action
            FROM predictions p
            LEFT JOIN monitoring_logs m ON p.monitoring_log_id = m.id
            LEFT JOIN alerts a ON a.prediction_id = p.id
            ORDER BY p.id DESC LIMIT %s
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        cursor.close()
        conn.close()

        history = []
        for row in rows:
            if isinstance(row, dict):
                evidence = _parse_json(row.get("evidence_json"))
                ts = row.get("timestamp")
                raw_risk = evidence.get("risk_decision", {}).get("risk_score")
                if raw_risk is None:
                    raw_risk = row.get("risk_score")
                try:
                    precise_risk = round(float(raw_risk), 2)
                except (ValueError, TypeError):
                    precise_risk = 0.0

                history.append({
                    "id": row["id"],
                    "detection_timestamp": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
                    "file_name": row.get("file_name"),
                    "file_path": row.get("file_path"),
                    "event_type": row.get("event_type"),
                    "prediction": row.get("prediction"),
                    "confidence": float(row.get("confidence") or 0),
                    "ransomware_probability": evidence.get("prediction", {}).get("ransomware_probability"),
                    "risk_score": precise_risk,
                    "risk_level": evidence.get("risk_decision", {}).get("risk_level") or row.get("alert_risk_level") or "LOW",
                    "decision": evidence.get("risk_decision", {}).get("decision"),
                    "model_name": row.get("model_name"),
                    "model_version": row.get("model_version"),
                    "alert_id": row.get("alert_id"),
                    "alert_severity": row.get("severity"),
                    "recommended_action": row.get("recommended_action"),
                    "source": "live",
                    "demo": False,
                })
        return jsonify({"source": "live", "demo": False, "history": history})
    except Exception as err:
        logger.warning("Prediction history unavailable: %s", err)
        return jsonify({"source": "live", "demo": False, "history": [], "error": True, "message": str(err)}), 503


@prediction_bp.route("/<pred_id>", methods=["GET"])
def get_prediction_detail(pred_id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT p.id, p.prediction, p.confidence, p.risk_score,
                   p.model_name, p.model_version, p.evidence_json, p.timestamp,
                   m.file_name, m.file_path, m.event_type,
                   a.alert_id, a.severity, a.risk_level AS alert_risk_level,
                   a.decision AS alert_decision, a.title, a.message,
                   a.recommended_action, a.response_json, a.reasons_json
            FROM predictions p
            LEFT JOIN monitoring_logs m ON p.monitoring_log_id = m.id
            LEFT JOIN alerts a ON a.prediction_id = p.id
            WHERE p.id = %s
            """,
            (pred_id,),
        )
        row = cursor.fetchone()
        cursor.close()
        conn.close()
        if not row:
            return jsonify({"error": True, "message": "Prediction not found"}), 404

        if not isinstance(row, dict):
            raise RuntimeError("Tuple database rows are not supported by this route.")

        evidence = _parse_json(row.get("evidence_json"))
        response_json = _parse_json(row.get("response_json"))
        reasons = _parse_json(row.get("reasons_json"))
        ts = row.get("timestamp")
        pred_section = evidence.get("prediction", {})
        risk_section = evidence.get("risk_decision", {})
        layer2 = evidence.get("layer2", {})
        layer6a = evidence.get("layer6a", {})
        layer6b = evidence.get("layer6b", {})
        alert = evidence.get("alert", {})

        raw_risk = risk_section.get("risk_score")
        if raw_risk is None:
            raw_risk = row.get("risk_score")
        try:
            precise_risk = round(float(raw_risk), 2)
        except (ValueError, TypeError):
            precise_risk = 0.0

        return jsonify({
            "id": row["id"],
            "threat_classification": row.get("prediction"),
            "prediction": row.get("prediction"),
            "confidence": float(row.get("confidence") or 0),
            "ransomware_probability": pred_section.get("ransomware_probability"),
            "benign_probability": pred_section.get("benign_probability"),
            "risk_score": precise_risk,
            "risk_level": risk_section.get("risk_level") or row.get("alert_risk_level") or "LOW",
            "decision": risk_section.get("decision") or row.get("alert_decision"),
            "first_observed": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
            "detection_time": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
            "affected_file": row.get("file_name"),
            "affected_path": row.get("file_path"),
            "event_type": row.get("event_type"),
            "model_name": row.get("model_name"),
            "model_version": row.get("model_version"),
            "threshold": pred_section.get("threshold", 0.69),
            "feature_count": layer2.get("feature_count", 33),
            "model_accuracy": 98.45,
            "evidence": evidence,
            "layer2": layer2,
            "layer6a": layer6a,
            "layer6b": layer6b,
            "risk_decision": risk_section,
            "alert": {
                **alert,
                "alert_id": row.get("alert_id") or alert.get("alert_id"),
                "severity": row.get("severity") or alert.get("severity"),
                "risk_level": row.get("alert_risk_level") or alert.get("risk_level"),
                "decision": row.get("alert_decision") or alert.get("decision"),
                "title": row.get("title") or alert.get("title"),
                "message": row.get("message") or alert.get("message"),
                "recommended_action": row.get("recommended_action") or alert.get("recommended_action"),
                "response": response_json or alert.get("response", {}),
                "reasons": reasons or alert.get("reasons", []),
            },
            "source": "live",
            "demo": False,
        })
    except Exception as err:
        logger.warning("Prediction detail unavailable: %s", err)
        return jsonify({"error": True, "message": str(err)}), 503
