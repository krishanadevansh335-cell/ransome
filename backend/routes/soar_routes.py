"""
Stages 5-8 SOAR API routes: Human-Approved Responses, Incidents, Verification, Reports.
"""

from __future__ import annotations

from flask import Blueprint, Response, jsonify, request

try:
    from backend.incident_manager import PersistenceError, incident_manager
    from backend.report_generator import generate_post_incident_report, render_incident_pdf
    from backend.resolution_verifier import resolution_verifier
    from backend.response_manager import response_manager
    from backend.runbook_engine import runbook_engine
except ImportError:
    from incident_manager import PersistenceError, incident_manager
    from report_generator import generate_post_incident_report, render_incident_pdf
    from resolution_verifier import resolution_verifier
    from response_manager import response_manager
    from runbook_engine import runbook_engine

soar_bp = Blueprint("soar", __name__)


def _sync_action_to_incident(action: dict) -> None:
    inc_id = action.get("incident_id")
    if inc_id and incident_manager.get_incident(inc_id):
        incident_manager.attach_response_action(inc_id, action)
    exec_id = action.get("execution_id")
    step_id = action.get("step_id")
    if exec_id and step_id:
        runbook_engine.sync_approval_step(
            execution_id=exec_id,
            step_id=step_id,
            decision=action.get("approval_status", "PENDING_APPROVAL"),
            execution_status=action.get("execution_status"),
            action_id=action.get("action_id"),
        )


@soar_bp.route("/responses/pending", methods=["GET"])
def list_pending_responses():
    return jsonify({"pending_actions": response_manager.list_pending_approvals()}), 200


@soar_bp.route("/responses/recommend", methods=["POST"])
def recommend_response():
    payload = request.get_json(silent=True) or {}
    try:
        action = response_manager.recommend_action(
            incident_id=payload.get("incident_id", "INC-UNKNOWN"),
            action_type=payload.get("action_type", "isolate_host"),
            target=payload.get("target", "endpoint"),
            reason=payload.get("reason", "Ransomware containment"),
            dry_run=bool(payload.get("dry_run", True)),
            execution_id=payload.get("execution_id"),
            step_id=payload.get("step_id"),
        )
        _sync_action_to_incident(action)
        return jsonify(action), 200
    except ValueError as err:
        return jsonify({"error": str(err)}), 409
    except ConnectionError as err:
        return jsonify({"error": str(err), "persisted": False}), 503


@soar_bp.route("/responses/<action_id>/approve", methods=["POST"])
def approve_response(action_id: str):
    payload = request.get_json(silent=True) or {}
    try:
        action = response_manager.approve_action(
            action_id,
            approver=payload.get("approver", "analyst"),
            comment=payload.get("comment", ""),
        )
    except KeyError as err:
        return jsonify({"error": str(err)}), 404
    except RuntimeError as err:
        return jsonify({"error": str(err)}), 409
    except ConnectionError as err:
        return jsonify({"error": str(err), "persisted": False}), 503
    _sync_action_to_incident(action)
    return jsonify(action), 200


@soar_bp.route("/responses/<action_id>/reject", methods=["POST"])
def reject_response(action_id: str):
    payload = request.get_json(silent=True) or {}
    try:
        action = response_manager.reject_action(
            action_id,
            approver=payload.get("approver", "analyst"),
            reason=payload.get("reason", ""),
        )
    except KeyError as err:
        return jsonify({"error": str(err)}), 404
    except RuntimeError as err:
        return jsonify({"error": str(err)}), 409
    except ConnectionError as err:
        return jsonify({"error": str(err), "persisted": False}), 503
    _sync_action_to_incident(action)
    return jsonify(action), 200


@soar_bp.route("/responses/<action_id>/execute", methods=["POST"])
def execute_response(action_id: str):
    try:
        action = response_manager.execute_action(action_id)
        _sync_action_to_incident(action)
        return jsonify(action), 200
    except KeyError as err:
        return jsonify({"error": str(err)}), 404
    except PermissionError as err:
        return jsonify({"error": str(err)}), 403
    except RuntimeError as err:
        return jsonify({"error": str(err)}), 409
    except ConnectionError as err:
        return jsonify({"error": str(err), "persisted": False}), 503


@soar_bp.route("/incidents", methods=["GET", "POST"])
def incidents():
    if request.method == "GET":
        return jsonify({"incidents": incident_manager.list_incidents()}), 200
    payload = request.get_json(silent=True) or {}
    try:
        ticket = incident_manager.create_incident(
            incident_id=payload.get("incident_id"),
            severity=payload.get("severity", "medium"),
            confidence=float(payload.get("confidence", 0.5)),
            affected_endpoints=payload.get("affected_endpoints", []),
            evidence_ref=payload.get("evidence_ref"),
            investigation_summary=payload.get("investigation_summary"),
            runbook_execution=payload.get("runbook_execution"),
            ransomware_type=payload.get("ransomware_type"),
        )
        return jsonify(ticket), 201
    except PersistenceError as err:
        return jsonify({"error": str(err), "durable": False}), 503


@soar_bp.route("/incidents/<incident_id>", methods=["GET"])
def get_incident(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    return jsonify(ticket), 200


@soar_bp.route("/incidents/<incident_id>/verify", methods=["POST"])
def verify_incident(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    payload = request.get_json(silent=True) or {}
    result = resolution_verifier.verify_resolution(
        incident=ticket,
        post_containment_fs_events=payload.get("post_containment_fs_events"),
        active_malicious_pids=payload.get("active_malicious_pids"),
        containment_confirmed=bool(payload.get("containment_confirmed", False)),
    )
    ticket["verification_result"] = result
    incident_manager.update_status(incident_id, result["verification_status"])
    return jsonify(result), 200


@soar_bp.route("/incidents/<incident_id>/report", methods=["GET"])
def get_incident_report(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    report = generate_post_incident_report(ticket)
    return jsonify(report), 200


@soar_bp.route("/incidents/<incident_id>/pdf", methods=["GET"])
def get_incident_pdf(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    pdf_bytes = render_incident_pdf(ticket)
    return Response(
        pdf_bytes,
        status=200,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{incident_id}.pdf"'},
    )
