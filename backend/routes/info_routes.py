"""
Information Dashboard API routes: Triage, Incident Investigation, Analysis, Device Metrics.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

try:
    from backend.analysis import analyze_incident
    from backend.incident import get_consolidated_incident, get_device_metrics
    from backend.triage import list_prioritized_triage
except ImportError:
    from analysis import analyze_incident
    from incident import get_consolidated_incident, get_device_metrics
    from triage import list_prioritized_triage

info_bp = Blueprint("info", __name__)


@info_bp.route("/info/triage", methods=["GET"])
def info_triage():
    limit = min(100, max(1, request.args.get("limit", default=50, type=int) or 50))
    return jsonify({"triage": list_prioritized_triage(limit=limit)}), 200


@info_bp.route("/info/incident/<incident_id>", methods=["GET"])
def info_incident(incident_id: str):
    data = get_consolidated_incident(incident_id)
    if not data:
        return jsonify({"error": "Incident not found"}), 404
    return jsonify(data), 200


@info_bp.route("/info/analysis/<incident_id>", methods=["GET"])
def info_analysis(incident_id: str):
    data = analyze_incident(incident_id)
    if not data:
        return jsonify({"error": "Incident not found"}), 404
    return jsonify(data), 200


@info_bp.route("/info/device-metrics", methods=["GET"])
def info_device_metrics():
    device_id = (request.args.get("device_id") or "").strip() or None
    return jsonify({"device_metrics": get_device_metrics(device_id)}), 200
