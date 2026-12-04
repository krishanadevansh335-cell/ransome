"""
Stage 3 AI-Powered Incident Investigation API routes.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

try:
    from backend.evidence_collector import evidence_collector
    from backend.incident_investigator import investigate_incident
except ImportError:
    from evidence_collector import evidence_collector
    from incident_investigator import investigate_incident

investigation_bp = Blueprint("investigation", __name__)


@investigation_bp.route("/investigate", methods=["POST"])
def investigate():
    """
    Run Stage 3 AI-powered incident investigation.
    Accepts either a pre-collected `evidence_bundle` or Stage 2 trigger parameters
    (`filesystem_events`, `target_pids`, `lookback_minutes`).
    """
    payload = request.get_json(silent=True) or {}
    evidence_bundle = payload.get("evidence_bundle")

    if not evidence_bundle:
        fs_events = payload.get("filesystem_events")
        if fs_events is None:
            try:
                from backend.monitor import monitor_service
            except ImportError:
                from monitor import monitor_service
            try:
                fs_events = monitor_service.get_events(limit=int(payload.get("max_events", 50)))
            except Exception:
                fs_events = []
        evidence_bundle = evidence_collector.collect_evidence_bundle(
            filesystem_events=fs_events,
            trigger_event=payload.get("trigger_event"),
            target_pids=payload.get("target_pids"),
            lookback_minutes=int(payload.get("lookback_minutes", 15)),
            max_events=int(payload.get("max_events", 50)),
        )

    report = investigate_incident(evidence_bundle)
    return jsonify(report), 200
