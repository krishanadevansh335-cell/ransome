"""Internal Flask routes for advisory-only local AI Chat."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

try:
    from backend.ai_chat import chat_service
    from backend.incident_manager import incident_manager
except ImportError:
    from ai_chat import chat_service
    from incident_manager import incident_manager

ai_chat_bp = Blueprint("ai_chat", __name__)


@ai_chat_bp.route("/incidents/<incident_id>/chat", methods=["POST"])
def chat_about_incident(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    body = request.get_json(silent=True) or {}
    question = str(body.get("question") or "").strip()
    if not question:
        return jsonify({"error": "question is required"}), 400
    result = chat_service.answer_question(ticket, question)
    return jsonify(result), 200
