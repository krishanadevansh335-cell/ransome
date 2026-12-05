"""
Detection blueprint providing:
- POST /api/detection/folder/start (Quick folder behavioral check start)
- GET  /api/detection/folder/<session_id> (Quick folder behavioral check status/result)
- POST /api/detection/file (Safe static single file inspection via multipart upload or raw binary)
"""

from __future__ import annotations

import logging
from flask import Blueprint, jsonify, request
from werkzeug.utils import secure_filename

try:
    from backend.detection_service import quick_check_manager, inspect_static_file
    from backend.rulebook_engine import rulebook_executor
except ImportError:
    from detection_service import quick_check_manager, inspect_static_file
    from rulebook_engine import rulebook_executor

logger = logging.getLogger(__name__)

detection_bp = Blueprint("detection", __name__)


@detection_bp.route("/folder/start", methods=["POST"])
def start_folder_check():
    """
    Start an isolated temporary behavioral folder observation.
    Accepts: { "directory": "...", "duration_seconds": 30.0 }
    """
    data = request.get_json(silent=True) or {}
    directory = data.get("directory")
    duration = data.get("duration_seconds", 30.0)

    if not directory:
        return jsonify({
            "status": "error",
            "error": "Directory path is required."
        }), 400

    success, result = quick_check_manager.start_session(
        directory=directory,
        duration_seconds=duration,
    )

    if not success:
        return jsonify({
            "status": "error",
            "error": result.get("error", "Validation failed")
        }), 400

    return jsonify(result), 202


@detection_bp.route("/folder/<session_id>", methods=["GET"])
def get_folder_check_status(session_id: str):
    """
    Get status and results of an isolated folder check session.
    """
    session_data = quick_check_manager.get_session(session_id)
    if not session_data:
        return jsonify({
            "status": "error",
            "error": f"Session '{session_id}' not found."
        }), 404

    return jsonify(session_data), 200


@detection_bp.route("/file", methods=["POST"])
def inspect_file_endpoint():
    """
    Perform safe static inspection on an uploaded file.
    NEVER EXECUTES THE FILE.
    Accepts multipart/form-data with file or raw binary payload.
    """
    file_bytes = b""
    filename = "unnamed_file"

    if "file" in request.files:
        uploaded_file = request.files["file"]
        if uploaded_file.filename:
            filename = secure_filename(uploaded_file.filename) or "uploaded_file"
        file_bytes = uploaded_file.read()
    elif request.data:
        file_bytes = request.data
        filename = request.headers.get("X-File-Name", "uploaded_file.bin")
    else:
        return jsonify({
            "status": "error",
            "error": "No file uploaded. Provide multipart/form-data 'file' or request binary data."
        }), 400

    try:
        report = inspect_static_file(file_bytes=file_bytes, original_filename=filename)
        return jsonify(report), 200
    except Exception as err:
        logger.exception("Static file inspection failed: %s", err)
        return jsonify({
            "status": "error",
            "error": f"File inspection failed: {err}"
        }), 500


@detection_bp.route("/rulebook-trigger", methods=["POST"])
def trigger_rulebook_execution():
    """Trigger automated Response Rulebook execution for a classified threat or ticket."""
    data = request.get_json(silent=True) or {}
    r_type = data.get("ransomware_type")
    if not r_type:
        try:
            from backend.rulebook_engine import triage_threat
        except ImportError:
            from rulebook_engine import triage_threat
        triage = triage_threat(features=data.get("features"), evidence=data.get("evidence"))
        r_type = triage["ransomware_type"]

    record = rulebook_executor.trigger(
        ransomware_type=str(r_type),
        session_id=str(data.get("ticket_id") or data.get("session_id") or ""),
        context={"source": "argus_response_page", "title": data.get("title", "")},
        async_exec=True,
    )
    return jsonify(record), 202


@detection_bp.route("/rulebook/<execution_or_session_id>", methods=["GET"])
def get_rulebook_execution(execution_or_session_id: str):
    """Get live or completed automated Response Rulebook execution status."""
    record = rulebook_executor.get_execution(execution_or_session_id)
    if not record:
        return jsonify({
            "status": "error",
            "error": f"Rulebook execution '{execution_or_session_id}' not found."
        }), 404
    return jsonify(record), 200
