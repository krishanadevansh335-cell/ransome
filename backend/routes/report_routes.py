"""Report/history routes backed by the real detection records."""

from __future__ import annotations

import io
import json
import logging

from flask import Blueprint, jsonify, send_file

try:
    from backend.database import get_db_connection
    from backend.report_generator import report_generator
except ImportError:
    from database import get_db_connection
    from report_generator import report_generator

logger = logging.getLogger(__name__)
report_bp = Blueprint("report", __name__)


def _parse_json(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return {}


@report_bp.route("", methods=["GET"])
def get_reports():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT p.id AS prediction_id, p.id, p.prediction, p.confidence, p.risk_score,
                   p.model_name, p.model_version, p.evidence_json, p.timestamp,
                   m.file_name, m.file_path, m.event_type,
                   a.alert_id, a.severity, a.risk_level, a.decision,
                   a.recommended_action
            FROM predictions p
            LEFT JOIN monitoring_logs m ON p.monitoring_log_id = m.id
            LEFT JOIN alerts a ON a.prediction_id = p.id
            ORDER BY p.id DESC LIMIT 50
            """
        )
        rows = cursor.fetchall()
        cursor.close()
        conn.close()

        reports = []
        for row in rows:
            evidence = _parse_json(row.get("evidence_json"))
            ts = row.get("timestamp")
            built = report_generator.build_report_data(row)
            reports.append({
                **built,
                "prediction_id": row.get("prediction_id") or row.get("id"),
                "alert_id": row.get("alert_id"),
                "file_name": row.get("file_name"),
                "file_path": row.get("file_path"),
                "event_type": row.get("event_type"),
            })
        return jsonify({"source": "live", "demo": False, "reports": reports})

    except Exception as err:
        logger.warning("Reports unavailable: %s", err)
        return jsonify({"source": "live", "demo": False, "reports": [], "error": True, "message": str(err)}), 503


@report_bp.route("/<report_id>", methods=["GET"])
def get_report_by_id(report_id):
    raw_id = str(report_id).replace("RG-", "")
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT p.id AS prediction_id, p.id, p.prediction, p.confidence, p.risk_score,
                   p.model_name, p.model_version, p.evidence_json, p.timestamp,
                   m.file_name, m.file_path, m.event_type,
                   a.alert_id, a.severity, a.risk_level, a.decision,
                   a.title, a.message, a.recommended_action,
                   a.response_json, a.reasons_json
            FROM predictions p
            LEFT JOIN monitoring_logs m ON p.monitoring_log_id = m.id
            LEFT JOIN alerts a ON a.prediction_id = p.id
            WHERE p.id = %s
            """,
            (raw_id,),
        )
        row = cursor.fetchone()

        if not row:
            cursor.close()
            conn.close()
            return jsonify({"error": True, "message": "Report not found"}), 404

        evidence = _parse_json(row.get("evidence_json"))
        window_log_ids = evidence.get("extra", {}).get("window_log_ids", [])
        log_rows = []

        if window_log_ids:
            placeholders = ",".join(["%s"] * len(window_log_ids))
            cursor.execute(
                f"""
                SELECT id, file_name, file_path, event_type, file_size, risk_score, layer, status, timestamp
                FROM monitoring_logs
                WHERE id IN ({placeholders})
                ORDER BY id DESC LIMIT 50
                """,
                tuple(window_log_ids),
            )
            log_rows = cursor.fetchall()

        cursor.close()
        conn.close()

        # Build normalized report
        report_data = report_generator.build_report_data(row, logs=log_rows)

        # Enrich with sub-sections for frontend detail views
        risk = evidence.get("risk_decision", {})
        alert = evidence.get("alert", {})
        response_json = _parse_json(row.get("response_json"))
        reasons_json = _parse_json(row.get("reasons_json"))

        return jsonify({
            **report_data,
            "id": row.get("prediction_id") or row.get("id"),
            "layer2": evidence.get("layer2", {}),
            "layer6a": evidence.get("layer6a", {}),
            "layer6b": evidence.get("layer6b", {}),
            "risk_decision": risk,
            "alert": {
                **alert,
                "alert_id": row.get("alert_id") or alert.get("alert_id"),
                "severity": row.get("severity") or alert.get("severity") or report_data.get("alert_severity"),
                "risk_level": row.get("risk_level") or alert.get("risk_level") or report_data.get("risk_level"),
                "decision": row.get("decision") or alert.get("decision") or report_data.get("decision"),
                "title": row.get("title") or alert.get("title"),
                "message": row.get("message") or alert.get("message"),
                "recommended_action": row.get("recommended_action") or alert.get("recommended_action") or report_data.get("recommended_action"),
                "reasons": reasons_json or alert.get("reasons", []),
                "response": response_json or alert.get("response", {}),
            },
        })
    except Exception as err:
        logger.warning("Report detail unavailable: %s", err)
        return jsonify({"error": True, "message": str(err)}), 503


@report_bp.route("/<report_id>/pdf", methods=["GET"])
@report_bp.route("/export/<report_id>", methods=["GET"])
def export_report_pdf(report_id):
    response = get_report_by_id(report_id)
    payload = response.get_json() if hasattr(response, "get_json") else response
    if not payload or payload.get("error"):
        return jsonify(payload or {"error": True}), 404
    try:
        pdf_bytes = report_generator.generate_pdf(payload)
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"Incident_Report_{report_id}.pdf",
        )
    except Exception as err:
        logger.exception("PDF generation failed: %s", err)
        return jsonify({"error": "PDF generation failed", "message": str(err)}), 500
