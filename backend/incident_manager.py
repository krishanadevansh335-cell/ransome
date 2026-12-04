"""
Stage 6: Persistent Incident Ticket Manager for ARGUS.

Manages unique incident IDs, severity/confidence, evidence references,
investigation summaries, runbook details, approval history, response status,
and incident lifecycle states.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from backend.database import get_db_connection
except ImportError:
    from database import get_db_connection

logger = logging.getLogger(__name__)


class PersistenceError(ConnectionError):
    """Raised when strict_persistence=True and MySQL is unreachable."""

VALID_LIFECYCLE_STATES = {
    "OPEN",
    "PARTIAL",
    "INVESTIGATING",
    "AWAITING_APPROVAL",
    "CONTAINED",
    "UNRESOLVED",
    "VERIFICATION_FAILED",
    "VERIFIED_RESOLVED",
    "RESOLVED",
    "CLOSED",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class IncidentManager:
    """Manages persistent incident tickets with in-memory fallback for offline tests."""

    def __init__(self, strict_persistence: Optional[bool] = None) -> None:
        self._incidents: Dict[str, Dict[str, Any]] = {}
        self.strict_persistence = (
            strict_persistence
            if strict_persistence is not None
            else os.getenv("ARGUS_STRICT_PERSISTENCE", "").lower() in ("1", "true", "yes")
        )

    def create_incident(
        self,
        severity: str,
        confidence: float,
        affected_endpoints: List[str],
        evidence_ref: Optional[Dict[str, Any]] = None,
        investigation_summary: Optional[Dict[str, Any]] = None,
        runbook_execution: Optional[Dict[str, Any]] = None,
        incident_id: Optional[str] = None,
        ransomware_type: Optional[str] = None,
        source: str = "watchdog",
        related_incident_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        incident_id = incident_id or f"INC-{uuid.uuid4().hex[:10].upper()}"
        inferred_type = ransomware_type or (investigation_summary or {}).get("ransomware_type")
        now = _utc_now_iso()
        existing = self._incidents.get(incident_id)
        if existing:
            existing["severity"] = severity or existing["severity"]
            existing["confidence"] = confidence if confidence is not None else existing["confidence"]
            if inferred_type:
                existing["ransomware_type"] = inferred_type
            if affected_endpoints:
                existing["affected_endpoints"] = affected_endpoints
            if evidence_ref:
                existing["evidence_ref"] = evidence_ref
            if investigation_summary:
                existing["investigation_summary"] = investigation_summary
            if runbook_execution:
                existing["runbook_execution"] = runbook_execution
            existing["updated_at"] = now
            self._persist_to_db(existing)
            return existing

        ticket = {
            "incident_id": incident_id,
            "source": source,
            "related_incident_id": related_incident_id,
            "status": "OPEN",
            "severity": severity,
            "confidence": confidence,
            "ransomware_type": inferred_type,
            "affected_endpoints": affected_endpoints,
            "evidence_ref": evidence_ref or {},
            "investigation_summary": investigation_summary or {},
            "runbook_execution": runbook_execution or {},
            "approval_history": [],
            "response_actions": [],
            "verification_result": None,
            "created_at": now,
            "updated_at": now,
        }
        self._incidents[incident_id] = ticket
        self._persist_to_db(ticket)
        return ticket

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        if incident_id in self._incidents:
            return self._incidents[incident_id]
        try:
            conn = get_db_connection()
            if conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT ticket_data FROM incidents WHERE id = %s", (incident_id,))
                    row = cur.fetchone()
                conn.close()
                if row:
                    raw = row["ticket_data"] if isinstance(row, dict) else row[0]
                    data = json.loads(raw) if isinstance(raw, str) else raw
                    data["persistence_backend"] = "mysql"
                    data["durable"] = True
                    self._incidents[incident_id] = data
                    return data
        except Exception as err:
            if self.strict_persistence:
                raise PersistenceError(f"Failed to read incident '{incident_id}': {err}") from err
        return None

    def list_incidents(self) -> List[Dict[str, Any]]:
        return list(self._incidents.values())

    def update_status(self, incident_id: str, new_status: str) -> Dict[str, Any]:
        if new_status not in VALID_LIFECYCLE_STATES:
            raise ValueError(f"Invalid incident status: {new_status}")
        ticket = self._incidents.get(incident_id)
        if not ticket:
            raise KeyError(f"Incident '{incident_id}' not found")
        ticket["status"] = new_status
        ticket["updated_at"] = _utc_now_iso()
        self._persist_to_db(ticket)
        return ticket

    def attach_response_action(self, incident_id: str, action: Dict[str, Any]) -> Dict[str, Any]:
        ticket = self._incidents.get(incident_id)
        if not ticket:
            raise KeyError(f"Incident '{incident_id}' not found")
        aid = action.get("action_id")
        existing_idx = next((i for i, a in enumerate(ticket["response_actions"]) if a.get("action_id") == aid), None)
        if existing_idx is not None:
            ticket["response_actions"][existing_idx] = action
        else:
            ticket["response_actions"].append(action)

        # Rebuild deduplicated approval history from attached actions
        ticket["approval_history"] = [
            entry for act in ticket["response_actions"] for entry in (act.get("approval_history") or [])
        ]
        ticket["updated_at"] = _utc_now_iso()
        self._persist_to_db(ticket)
        return ticket

    def _persist_to_db(self, ticket: Dict[str, Any]) -> None:
        try:
            conn = get_db_connection()
            if not conn:
                return
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incidents (id, prediction_id, status, severity, confidence, ticket_data)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        prediction_id = VALUES(prediction_id),
                        status = VALUES(status),
                        severity = VALUES(severity),
                        confidence = VALUES(confidence),
                        ticket_data = VALUES(ticket_data)
                    """,
                    (
                        ticket["incident_id"],
                        ticket.get("prediction_id"),
                        ticket["status"],
                        ticket["severity"],
                        float(ticket["confidence"]),
                        json.dumps(ticket),
                    ),
                )
            conn.commit()
            conn.close()
            ticket["persistence_backend"] = "mysql"
            ticket["durable"] = True
            ticket.pop("persistence_warning", None)
        except Exception as err:
            ticket["persistence_backend"] = "memory_fallback"
            ticket["durable"] = False
            ticket["persistence_warning"] = f"MySQL persistence failed; stored in memory only: {err}"
            if self.strict_persistence:
                raise PersistenceError(ticket["persistence_warning"]) from err
            logger.debug("Incident DB persistence skipped (using in-memory store): %s", err)


incident_manager = IncidentManager()
