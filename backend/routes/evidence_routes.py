"""
Stage 2 Evidence Collection API routes.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

try:
    from backend.evidence_collector import evidence_collector
    from backend.monitor import monitor_service
except ImportError:
    from evidence_collector import evidence_collector
    from monitor import monitor_service

evidence_bp = Blueprint("evidence", __name__)


@evidence_bp.route("/collect", methods=["GET", "POST"])
def collect_evidence():
    """
    Collect a correlated Stage 2 evidence bundle.
    Accepts optional JSON/query: filesystem_events, trigger_event, target_pids, lookback_minutes, max_events.
    """
    payload = request.get_json(silent=True) or {}
    trigger_event = payload.get("trigger_event")
    target_pids = payload.get("target_pids")
    lookback_minutes = max(1, min(int(payload.get("lookback_minutes", request.args.get("lookback_minutes", 15))), 1440))
    max_events = max(1, min(int(payload.get("max_events", request.args.get("max_events", 50))), 500))

    fs_events = payload.get("filesystem_events")
    if fs_events is None:
        try:
            fs_events = monitor_service.get_recent_events(limit=max_events)
        except Exception:
            fs_events = []

    bundle = evidence_collector.collect_evidence_bundle(
        filesystem_events=fs_events,
        trigger_event=trigger_event,
        target_pids=target_pids,
        lookback_minutes=lookback_minutes,
        max_events=max_events,
    )
    return jsonify(bundle), 200
