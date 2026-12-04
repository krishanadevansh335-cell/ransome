"""
Authenticated LAN ingestion routes for Laptop A (WHOLE) -> Laptop B (Supabase-backed ARGUS).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from pathlib import Path
from typing import Any, Dict

from flask import Blueprint, jsonify, request
from werkzeug.utils import secure_filename

try:
    from backend.supabase_store import SupabaseStore
except ImportError:
    from supabase_store import SupabaseStore

lan_bp = Blueprint("lan", __name__)
supabase_store = SupabaseStore()

MAX_EVIDENCE_BYTES = int(os.getenv("ARGUS_MAX_EVIDENCE_BYTES", str(25 * 1024 * 1024)))
ALLOWED_EVIDENCE_EXTS = {".json", ".txt", ".log", ".zip", ".csv", ".yar", ".bin"}


def _verify_hmac_signature(raw_body: bytes) -> bool:
    secret = (os.getenv("TICKET_IT_WEBHOOK_SECRET") or os.getenv("ARGUS_LAN_SECRET") or "").strip()
    if not secret:
        return True
    sig = (request.headers.get("X-ARGUS-Signature") or "").strip()
    if not sig:
        return False

    ts_hdr = (request.headers.get("X-ARGUS-Timestamp") or "").strip()
    nonce_hdr = (request.headers.get("X-ARGUS-Nonce") or "").strip()
    if ts_hdr and nonce_hdr:
        try:
            if abs(time.time() - float(ts_hdr)) > 300:
                return False
        except ValueError:
            return False
        if not supabase_store.check_and_store_nonce(nonce_hdr):
            return False
        body_hash = hashlib.sha256(raw_body).hexdigest()
        canonical = f"{request.method}\n{request.path}\n{ts_hdr}\n{nonce_hdr}\n{body_hash}".encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)

    if os.getenv("ARGUS_STRICT_HMAC", "").lower() in ("1", "true", "yes"):
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


@lan_bp.route("/lan/tickets", methods=["POST"])
def receive_lan_ticket():
    raw_body = request.get_data() or b""
    if not _verify_hmac_signature(raw_body):
        return jsonify({"error": {"code": "UNAUTHORIZED", "message": "Invalid X-ARGUS-Signature"}}), 401

    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    ext_id = payload.get("ticket_id") or payload.get("id")
    idem_key = request.headers.get("X-Idempotency-Key") or (f"WHOLE-{ext_id}" if ext_id else None)
    inc_id = payload.get("incident_id") or f"INC-{(idem_key or 'LAN')[:12].upper()}"

    ticket = {
        "incident_id": inc_id,
        "external_ticket_id": str(ext_id) if ext_id is not None else None,
        "organization_id": payload.get("organization_id", "default-org"),
        "source": str(payload.get("source") or "laptop_a"),
        "host": str(payload.get("host") or payload.get("device_id") or "laptop-a"),
        "status": "NEW",
        "severity": str(payload.get("severity") or "high").lower(),
        "confidence": float(payload.get("risk_score") or (payload.get("stage1") or {}).get("risk_score") or 0.5),
        "ransomware_type": payload.get("classification") or payload.get("ransomware_type"),
        "evidence_ref": payload.get("evidence_json") or payload.get("stage2") or payload.get("evidence_ref") or {},
        "investigation_summary": {"title": payload.get("title"), "description": payload.get("description")},
    }
    stored = supabase_store.upsert_incident(ticket, idempotency_key=idem_key)
    return jsonify({"acknowledged": True, "incident": stored}), 201


@lan_bp.route("/lan/tickets/<incident_id>/events", methods=["POST"])
def append_lan_detection_event(incident_id: str):
    raw_body = request.get_data() or b""
    if not _verify_hmac_signature(raw_body):
        return jsonify({"error": {"code": "UNAUTHORIZED", "message": "Invalid X-ARGUS-Signature"}}), 401
    if not supabase_store.get_incident(incident_id):
        return jsonify({"error": {"code": "NOT_FOUND", "message": "Incident not found"}}), 404
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    ev = supabase_store.append_detection_event(incident_id, payload)
    return jsonify({"acknowledged": True, "event": ev}), 201


@lan_bp.route("/lan/evidence", methods=["POST"])
def upload_lan_evidence():
    incident_id = (request.form.get("incident_id") or "").strip()
    inc = supabase_store.get_incident(incident_id) if incident_id else None
    if not inc:
        return jsonify({"error": {"code": "NOT_FOUND", "message": "Incident not found"}}), 404

    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "file is required"}}), 400

    filename = secure_filename(uploaded.filename)
    if Path(filename).suffix.lower() not in ALLOWED_EVIDENCE_EXTS:
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "Disallowed file type"}}), 400

    data = uploaded.read()
    if len(data) > MAX_EVIDENCE_BYTES:
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "File exceeds max size"}}), 400

    actual_sha256 = hashlib.sha256(data).hexdigest()
    expected_sha256 = (request.form.get("sha256") or request.headers.get("X-Evidence-SHA256") or "").strip().lower()
    if expected_sha256 and not hmac.compare_digest(actual_sha256, expected_sha256):
        return jsonify({"error": {"code": "HASH_MISMATCH", "message": "SHA-256 verification failed"}}), 400

    ev = supabase_store.record_evidence_item(
        incident_id=incident_id,
        filename=filename,
        sha256=actual_sha256,
        size_bytes=len(data),
        evidence_version=int(inc.get("evidence_version", 1)),
        file_bytes=data,
    )
    return jsonify(ev), 201


@lan_bp.route("/lan/tickets/<incident_id>/verification", methods=["POST"])
def submit_lan_verification(incident_id: str):
    raw_body = request.get_data() or b""
    if not _verify_hmac_signature(raw_body):
        return jsonify({"error": {"code": "UNAUTHORIZED", "message": "Invalid X-ARGUS-Signature"}}), 401
    inc = supabase_store.get_incident(incident_id)
    if not inc:
        return jsonify({"error": {"code": "NOT_FOUND", "message": "Incident not found"}}), 404
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    verdict = str(payload.get("status") or "INCONCLUSIVE").upper()
    if verdict not in ("PASSED", "FAILED", "INCONCLUSIVE"):
        return jsonify({"error": {"code": "VALIDATION_ERROR", "message": "Invalid verification status"}}), 400
    inc["verification_result"] = {"status": verdict, "details": payload.get("details") or {}, "verified_on": payload.get("host", "laptop_a")}
    if verdict == "PASSED" and inc.get("status") in ("IN_RESPONSE", "AWAITING_APPROVAL"):
        inc["status"] = "RESOLVED"
    stored = supabase_store.upsert_incident(inc)
    return jsonify(stored), 200


@lan_bp.route("/lan/tickets/<incident_id>", methods=["GET"])
def get_lan_ticket(incident_id: str):
    inc = supabase_store.get_incident(incident_id)
    if not inc:
        return jsonify({"error": {"code": "NOT_FOUND", "message": "Ticket not found"}}), 404
    inc["customer_messages"] = supabase_store.list_ticket_messages(incident_id, channel="customer_facing")
    return jsonify(inc), 200
