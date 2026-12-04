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
        items = incident_manager.list_incidents()
        status_q = (request.args.get("status") or "").strip().upper()
        source_q = (request.args.get("source") or "").strip().lower()
        risk_min = request.args.get("risk_score_min", type=float)
        if status_q:
            items = [i for i in items if str(i.get("status", "")).upper() == status_q]
        if source_q:
            items = [i for i in items if str(i.get("source", "watchdog")).lower() == source_q]
        if risk_min is not None:
            items = [i for i in items if float(i.get("confidence", 0.0)) >= risk_min]
        page = max(1, request.args.get("page", default=1, type=int) or 1)
        limit = min(100, max(1, request.args.get("limit", default=50, type=int) or 50))
        start = (page - 1) * limit
        return jsonify({"incidents": items[start : start + limit], "total": len(items), "page": page, "limit": limit}), 200
    payload = request.get_json(silent=True) or {}
    try:
        raw_conf = payload.get("risk_score", payload.get("confidence", 0.5))
        conf = float(raw_conf)
        if not (0.0 <= conf <= 1.0):
            return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "confidence must be between 0.0 and 1.0"}}), 400
    except (TypeError, ValueError):
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "confidence must be a number"}}), 400

    sev = str(payload.get("severity", "medium")).lower()
    if sev not in ("low", "medium", "high", "critical"):
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "severity must be low, medium, high, or critical"}}), 400

    try:
        evidence_ref = payload.get("evidence_ref") or {}
        if payload.get("file_path") and not evidence_ref.get("file_path"):
            evidence_ref = {**evidence_ref, "file_path": payload.get("file_path")}
        if payload.get("file_hash") and not evidence_ref.get("file_hash"):
            evidence_ref = {**evidence_ref, "file_hash": payload.get("file_hash")}
        inv_summary = payload.get("investigation_summary")
        if payload.get("note") and not inv_summary:
            inv_summary = {"note": payload.get("note")}
        default_src = "user" if (payload.get("file_path") or payload.get("note")) else "watchdog"
        ticket = incident_manager.create_incident(
            incident_id=payload.get("incident_id"),
            severity=sev,
            confidence=conf,
            affected_endpoints=payload.get("affected_endpoints", []),
            evidence_ref=evidence_ref,
            investigation_summary=inv_summary,
            runbook_execution=payload.get("runbook_execution"),
            ransomware_type=payload.get("ransomware_type"),
            source=payload.get("source", default_src),
            related_incident_id=payload.get("related_incident_id"),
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


_notifications: list[dict] = []


def _transition_error(current: str, expected: str):
    return jsonify({
        "error": {
            "code": "INVALID_TRANSITION",
            "message": f"Incident is '{current}', expected '{expected}'",
        }
    }), 409


@soar_bp.route("/incidents/<incident_id>/classify", methods=["POST"])
def classify_incident(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    if str(ticket.get("status", "")).upper() != "OPEN":
        return _transition_error(ticket.get("status", ""), "OPEN")
    payload = request.get_json(silent=True) or {}
    if payload.get("classification"):
        ticket["ransomware_type"] = payload["classification"]
    incident_manager.update_status(incident_id, "INVESTIGATING")
    return jsonify(ticket), 200


@soar_bp.route("/incidents/<incident_id>/runbook", methods=["POST"])
def run_incident_runbook(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    if str(ticket.get("status", "")).upper() != "INVESTIGATING":
        return _transition_error(ticket.get("status", ""), "INVESTIGATING")
    payload = request.get_json(silent=True) or {}
    verdict = str(payload.get("classification") or ticket.get("ransomware_type") or "").lower()
    if verdict in ("benign", "false_positive", "safe"):
        incident_manager.update_status(incident_id, "CLOSED")
        return jsonify({"incident": ticket, "response_actions": []}), 200
    incident_manager.update_status(incident_id, "AWAITING_APPROVAL")
    return jsonify({"incident": ticket, "response_actions": ticket.get("response_actions", [])}), 200


@soar_bp.route("/incidents/<incident_id>/resolve", methods=["POST"])
def resolve_incident(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    if str(ticket.get("status", "")).upper() != "IN_RESPONSE":
        return _transition_error(ticket.get("status", ""), "IN_RESPONSE")
    incident_manager.update_status(incident_id, "RESOLVED")
    return jsonify(ticket), 200


@soar_bp.route("/incidents/<incident_id>/close", methods=["POST"])
def close_incident(incident_id: str):
    ticket = incident_manager.get_incident(incident_id)
    if not ticket:
        return jsonify({"error": "Incident not found"}), 404
    if str(ticket.get("status", "")).upper() != "RESOLVED":
        return _transition_error(ticket.get("status", ""), "RESOLVED")

    payload = request.get_json(silent=True) or {}
    ver_status = str((ticket.get("verification_result") or {}).get("status", "")).upper()
    override_reason = (payload.get("override_reason") or "").strip()
    approved_by = (payload.get("approved_by") or "").strip()
    if ver_status != "PASSED":
        if not (override_reason and approved_by):
            return jsonify({
                "error": {
                    "code": "VERIFICATION_REQUIRED",
                    "message": "Stage 7 verification must be PASSED, or provide override_reason and approved_by",
                }
            }), 409
        ticket["closure_override"] = {"override_reason": override_reason, "approved_by": approved_by}

    incident_manager.update_status(incident_id, "CLOSED")
    from datetime import datetime, timezone
    note = {
        "incident_id": incident_id,
        "status": "CLOSED",
        "summary": f"Issue {ticket.get('ransomware_type') or 'incident'} resolved and closed.",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _notifications.append(note)
    return jsonify({"incident": ticket, "notification": note}), 200


@soar_bp.route("/notifications", methods=["GET"])
def list_notifications():
    since = request.args.get("since")
    items = [n for n in _notifications if not since or n["created_at"] >= since]
    return jsonify({"notifications": items}), 200
