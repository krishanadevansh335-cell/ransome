"""
Stage 4 Runbook Engine API routes.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request

try:
    from backend.runbook_engine import runbook_engine
except ImportError:
    from runbook_engine import runbook_engine

runbook_bp = Blueprint("runbook", __name__)


@runbook_bp.route("/runbooks/select", methods=["POST"])
def select_runbook():
    payload = request.get_json(silent=True)
    if not payload or not isinstance(payload, dict):
        return jsonify({"error": "Valid JSON investigation_report payload is required."}), 400
    try:
        execution = runbook_engine.select_runbook(payload)
        return jsonify(execution), 200
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    except ConnectionError as err:
        return jsonify({"error": str(err), "persisted": False}), 503


@runbook_bp.route("/runbooks/<execution_id>/execute", methods=["POST"])
def execute_runbook(execution_id: str):
    payload = request.get_json(silent=True) or {}
    try:
        result = runbook_engine.execute_runbook(execution_id, context=payload.get("context"))
        return jsonify(result), 200
    except KeyError as err:
        return jsonify({"error": str(err)}), 404
    except RuntimeError as err:
        return jsonify({"error": str(err)}), 409
    except ConnectionError as err:
        return jsonify({"error": str(err), "persisted": False}), 503


@runbook_bp.route("/runbooks/<execution_id>", methods=["GET"])
def get_runbook_execution(execution_id: str):
    execution = runbook_engine.get_execution(execution_id)
    if not execution:
        return jsonify({"error": f"Runbook execution '{execution_id}' not found."}), 404
    return jsonify(execution), 200
