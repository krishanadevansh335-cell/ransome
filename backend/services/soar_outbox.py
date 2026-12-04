"""
Phase B Automatic Stage 1 -> Stage 6 Outbox Orchestrator (T1.3).

On a Stage 1 alert, enqueues a durable job (MySQL `soar_outbox` with in-memory
fallback) deduplicated on an alert fingerprint within `ARGUS_DEDUPE_WINDOW_SECONDS`.
A background worker executes:
  1. Stage 2: `evidence_collector.collect_evidence_bundle`
  2. Stage 3: `investigate_incident`
  3. Stage 4: `runbook_engine.select_runbook`
  4. Stage 6: `incident_manager.create_incident`
  5. Stage 5: Approval request creation ONLY (never executes containment)
Emits Socket.IO `incident.created`. On stage failure, writes `soar_audit_events`,
marks the incident `PARTIAL`, and records retry backoff.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

try:
    from backend.database import get_db_cursor
except ImportError:
    from database import get_db_cursor

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _get_dedupe_window_seconds() -> float:
    try:
        return max(1.0, float(os.getenv("ARGUS_DEDUPE_WINDOW_SECONDS", "60") or 60))
    except Exception:
        return 60.0


def _compute_fingerprint(payload: Dict[str, Any]) -> str:
    directory = str(payload.get("directory") or "")
    classification = str(payload.get("classification") or "").upper()
    severity = str(payload.get("severity") or "").upper()
    raw = f"{directory}|{classification}|{severity}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class SoarOutboxService:
    """DB-backed outbox with in-memory fallback for Stage 1 -> Stage 6 orchestration."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._dedupe_cache: Dict[str, Dict[str, Any]] = {}

    def enqueue_alert(self, payload: Dict[str, Any], process_async: bool = True) -> Dict[str, Any]:
        """Enqueue a Stage 1 alert job with fingerprint deduplication."""
        fp = _compute_fingerprint(payload)
        now = time.time()
        window = _get_dedupe_window_seconds()

        with self._lock:
            cached = self._dedupe_cache.get(fp)
            if cached and (now - cached["ts"]) < window:
                return {
                    "job_id": cached["job_id"],
                    "incident_id": cached["incident_id"],
                    "fingerprint": fp,
                    "deduplicated": True,
                }

            job_id = f"job-{uuid.uuid4().hex[:12]}"
            incident_id = f"INC-{fp[:10].upper()}"
            now_iso = _utc_now_iso()
            job = {
                "job_id": job_id,
                "fingerprint": fp,
                "incident_id": incident_id,
                "payload": payload,
                "status": "PENDING",
                "attempts": 0,
                "next_retry_at": None,
                "last_error": None,
                "created_at": now_iso,
                "updated_at": now_iso,
            }
            self._jobs[job_id] = job
            self._dedupe_cache[fp] = {
                "ts": now,
                "job_id": job_id,
                "incident_id": incident_id,
            }

        self._persist_outbox(job)

        if process_async:
            t = threading.Thread(
                target=self.process_job,
                args=(job_id,),
                daemon=True,
                name=f"soar-outbox-{job_id}",
            )
            t.start()

        return {
            "job_id": job_id,
            "incident_id": incident_id,
            "fingerprint": fp,
            "deduplicated": False,
        }

    def process_job(self, job_id: str) -> Dict[str, Any]:
        """Execute Stage 2 -> Stage 3 -> Stage 4 -> Stage 6 (+ Stage 5 approval request only)."""
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return {"status": "NOT_FOUND", "job_id": job_id}
            job["attempts"] += 1
            job["status"] = "RUNNING"
            job["updated_at"] = _utc_now_iso()
            payload = dict(job["payload"])
            incident_id = job["incident_id"]

        try:
            try:
                from backend.evidence_collector import evidence_collector
                from backend.incident_investigator import investigate_incident
                from backend.runbook_engine import runbook_engine
                from backend.incident_manager import incident_manager
                from backend.socket_events import socketio
            except ImportError:
                from evidence_collector import evidence_collector
                from incident_investigator import investigate_incident
                from runbook_engine import runbook_engine
                from incident_manager import incident_manager
                from socket_events import socketio

            # Stage 2: Evidence Collection (reuse pre-collected bundle if provided)
            bundle = payload.get("evidence_bundle") or evidence_collector.collect_evidence_bundle(
                filesystem_events=payload.get("filesystem_events") or [],
                trigger_event=payload.get("trigger_event") or {},
            )

            # Stage 3: AI/Heuristic Investigation
            investigation = investigate_incident(bundle)

            # Stage 4: Runbook Selection
            runbook = runbook_engine.select_runbook(investigation)

            # Stage 6: Incident Persistence
            sev = str(investigation.get("severity") or payload.get("severity") or "high").lower()
            if sev not in ("critical", "high", "medium", "low"):
                sev = "high"
            conf = float(investigation.get("confidence_score") or 0.5)
            host = (bundle.get("endpoint") or {}).get("hostname") or socket.gethostname()

            incident = incident_manager.create_incident(
                incident_id=incident_id,
                severity=sev,
                confidence=conf,
                affected_endpoints=[host],
                evidence_ref=bundle,
                investigation_summary=investigation,
                runbook_execution=runbook,
                ransomware_type=investigation.get("ransomware_type"),
            )

            # Stage 5: Create approval request ONLY (never execute automatically)
            try:
                from backend.response_manager import response_manager
            except ImportError:
                from response_manager import response_manager
            try:
                response_manager.recommend_action(
                    incident_id=incident_id,
                    action_type="isolate_host",
                    target=host,
                    reason=f"Auto-queued by Stage 1->6 outbox ({runbook.get('runbook_id')})",
                    dry_run=True,
                )
            except ValueError:
                pass

            with self._lock:
                job["status"] = "COMPLETED"
                job["updated_at"] = _utc_now_iso()
            self._persist_outbox(job)

            try:
                socketio.emit(
                    "incident.created",
                    {
                        "incident_id": incident_id,
                        "severity": sev,
                        "ransomware_type": incident.get("ransomware_type"),
                        "runbook_id": runbook.get("runbook_id"),
                        "analysis_source": investigation.get("analysis_source"),
                        "evidence_hash": bundle.get("sha256_integrity_hash"),
                    },
                )
            except Exception as emit_err:
                logger.debug("Socket.IO incident.created emit skipped: %s", emit_err)

            return {"status": "COMPLETED", "job_id": job_id, "incident": incident}

        except Exception as err:
            logger.warning("SOAR outbox job %s failed (marking PARTIAL): %s", job_id, err)
            backoff_s = min(300, 2 ** max(1, job["attempts"]))
            next_retry = (_utc_now() + timedelta(seconds=backoff_s)).isoformat()
            with self._lock:
                job["status"] = "RETRY_SCHEDULED"
                job["last_error"] = str(err)
                job["next_retry_at"] = next_retry
                job["updated_at"] = _utc_now_iso()
            self._persist_outbox(job)
            self._write_audit_event(
                entity_type="incident",
                entity_id=incident_id,
                event_name="STAGE_PIPELINE_FAILURE",
                payload={"job_id": job_id, "error": str(err), "attempts": job["attempts"], "next_retry_at": next_retry},
            )
            try:
                try:
                    from backend.incident_manager import incident_manager
                except ImportError:
                    from incident_manager import incident_manager
                if incident_manager.get_incident(incident_id) is None:
                    incident_manager.create_incident(
                        incident_id=incident_id,
                        severity=str(payload.get("severity") or "high").lower(),
                        confidence=0.0,
                        affected_endpoints=[socket.gethostname()],
                        investigation_summary={"error": str(err), "outbox_job_id": job_id},
                    )
                incident_manager.update_status(incident_id, "PARTIAL")
            except Exception as inc_err:
                logger.debug("Failed marking incident PARTIAL: %s", inc_err)

            return {"status": "PARTIAL", "job_id": job_id, "incident_id": incident_id, "error": str(err)}

    def _persist_outbox(self, job: Dict[str, Any]) -> None:
        try:
            with get_db_cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO soar_outbox
                    (job_id, fingerprint, incident_id, payload_json, status, attempts, next_retry_at, last_error, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        status=VALUES(status),
                        attempts=VALUES(attempts),
                        next_retry_at=VALUES(next_retry_at),
                        last_error=VALUES(last_error),
                        updated_at=VALUES(updated_at)
                    """,
                    (
                        job["job_id"],
                        job["fingerprint"],
                        job["incident_id"],
                        json.dumps(job["payload"], default=str),
                        job["status"],
                        job["attempts"],
                        job["next_retry_at"],
                        job["last_error"],
                        job["created_at"],
                        job["updated_at"],
                    ),
                )
        except Exception as err:
            logger.debug("soar_outbox DB persistence skipped: %s", err)

    def _write_audit_event(self, entity_type: str, entity_id: str, event_name: str, payload: Dict[str, Any]) -> None:
        try:
            with get_db_cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO soar_audit_events (entity_type, entity_id, event_name, payload_json, created_at)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (entity_type, entity_id, event_name, json.dumps(payload, default=str), _utc_now_iso()),
                )
        except Exception as err:
            logger.debug("soar_audit_events DB insert skipped: %s", err)


soar_outbox = SoarOutboxService()
