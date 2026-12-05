"""Internal & customer-facing Flask routes for advisory-only local AI Chat."""

from __future__ import annotations

from typing import Any, Dict

from flask import Blueprint, jsonify, request

try:
    from backend.ai_chat import chat_service
    from backend.incident_manager import incident_manager
    from backend.supabase_client import is_supabase_configured
    from backend.supabase_store import SupabaseStore
except ImportError:
    from ai_chat import chat_service
    from incident_manager import incident_manager
    from supabase_client import is_supabase_configured
    from supabase_store import SupabaseStore

ai_chat_bp = Blueprint("ai_chat", __name__)


def _sanitize_for_customer(ticket: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "incident_id": ticket.get("incident_id"),
        "status": ticket.get("status"),
        "severity": ticket.get("severity"),
        "ransomware_type": ticket.get("ransomware_type"),
        "verification_result": ticket.get("verification_result"),
        "created_at": ticket.get("created_at"),
        "updated_at": ticket.get("updated_at"),
    }


@ai_chat_bp.route("/incidents/<incident_id>/chat", methods=["GET", "POST"])
def chat_about_incident(incident_id: str):
    if request.method == "GET":
        channel = (request.args.get("channel") or "").strip() or None
        if is_supabase_configured():
            try:
                msgs = SupabaseStore().list_ticket_messages(incident_id, channel=channel)
                return jsonify({"messages": msgs}), 200
            except Exception:
                pass
        return jsonify({"messages": []}), 200

    ticket = incident_manager.get_incident(incident_id)
    if not ticket and is_supabase_configured():
        try:
            ticket = SupabaseStore().get_incident(incident_id)
        except Exception:
            ticket = None
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404

    body = request.get_json(silent=True) or {}
    question = str(body.get("question") or "").strip()
    if not question:
        return jsonify({"error": "question is required"}), 400

    channel = str(body.get("channel") or "internal_analyst").strip()
    if channel not in ("internal_analyst", "customer_facing"):
        return jsonify({"error": "channel must be internal_analyst or customer_facing"}), 400

    context = _sanitize_for_customer(ticket) if channel == "customer_facing" else ticket
    result = chat_service.answer_question(context, question)
    result["channel"] = channel

    if is_supabase_configured():
        try:
            store = SupabaseStore()
            store.add_ticket_message(incident_id, channel, "user" if channel == "customer_facing" else "analyst", question)
            store.add_ticket_message(incident_id, channel, "assistant", str(result.get("answer") or ""))
        except Exception:
            pass

    return jsonify(result), 200
