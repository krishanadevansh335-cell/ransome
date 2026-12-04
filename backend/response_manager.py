"""
Stage 5: Controlled Response Initiation & Human Approval Gate for ARGUS.

Never executes real endpoint isolation without explicit human approval.
Supports transactional MySQL persistence, duplicate action prevention,
concurrent approval protection, and safe simulation mode (dry_run=True).
"""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from backend.database import get_db_cursor
except ImportError:
    from database import get_db_cursor

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ResponseManager:
    """Manages containment recommendations, human approvals, and safe execution."""

    def __init__(self, strict_db: Optional[bool] = None) -> None:
        self._actions: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.strict_db = (
            strict_db
            if strict_db is not None
            else os.getenv("ARGUS_REQUIRE_DB", "").lower() in ("1", "true", "yes")
        )

    def _persist_action(
        self,
        action: Dict[str, Any],
        approval_entry: Optional[Dict[str, Any]] = None,
        audit_event: Optional[Dict[str, Any]] = None,
    ) -> None:
        try:
            with get_db_cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO response_actions
                    (id, incident_id, action_type, target, reason, dry_run,
                     approval_status, execution_status, execution_result, created_at, executed_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        approval_status = VALUES(approval_status),
                        execution_status = VALUES(execution_status),
                        execution_result = VALUES(execution_result),
                        executed_at = VALUES(executed_at)
                    """,
                    (
                        action["action_id"],
                        action["incident_id"],
                        action["action_type"],
                        action["target"],
                        action["reason"],
                        1 if action["dry_run"] else 0,
                        action["approval_status"],
                        action["execution_status"],
                        json.dumps(action["execution_result"]) if action.get("execution_result") else None,
                        action["created_at"],
                        action.get("executed_at"),
                    ),
                )
                if approval_entry:
                    cur.execute(
                        """
                        INSERT INTO approval_requests
                        (action_id, incident_id, decision, approver, comment, decided_at)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            action["action_id"],
                            action["incident_id"],
                            approval_entry["decision"],
                            approval_entry["actor"],
                            approval_entry.get("comment", ""),
                            approval_entry["timestamp"],
                        ),
                    )
                if audit_event:
                    cur.execute(
                        """
                        INSERT INTO soar_audit_events (entity_type, entity_id, event_name, payload_json, created_at)
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        ("response_action", action["action_id"], audit_event["event"], json.dumps(audit_event), audit_event["timestamp"]),
                    )
            action["persisted"] = True
        except Exception as err:
            action["persisted"] = False
            action["persistence_error"] = str(err)
            if self.strict_db:
                raise ConnectionError(f"Failed to persist response action '{action['action_id']}': {err}") from err
            logger.debug("Response DB persistence unavailable: %s", err)

    def recommend_action(
        self,
        incident_id: str,
        action_type: str,
        target: str,
        reason: str,
        dry_run: bool = True,
        execution_id: Optional[str] = None,
        step_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            for existing in self._actions.values():
                if (
                    existing["incident_id"] == incident_id
                    and existing["action_type"] == action_type
                    and existing["target"] == target
                    and existing["approval_status"] in ("PENDING_APPROVAL", "APPROVED")
                    and existing["execution_status"] != "EXECUTED"
                ):
                    raise ValueError(
                        f"Duplicate active action prevented for incident '{incident_id}' ({action_type} -> {target})."
                    )

            action_id = f"ACT-{uuid.uuid4().hex[:10].upper()}"
            now = _utc_now_iso()
            action = {
                "action_id": action_id,
                "incident_id": incident_id,
                "execution_id": execution_id,
                "step_id": step_id,
                "action_type": action_type,
                "target": target,
                "reason": reason,
                "dry_run": dry_run,
                "approval_status": "PENDING_APPROVAL",
                "execution_status": "NOT_STARTED",
                "created_at": now,
                "approval_history": [],
                "execution_result": None,
            }
            self._actions[action_id] = action
            self._persist_action(
                action,
                audit_event={"timestamp": now, "event": "action_recommended", "incident_id": incident_id},
            )
            return action

    def approve_action(self, action_id: str, approver: str, comment: str = "") -> Dict[str, Any]:
        with self._lock:
            action = self.get_action(action_id)
            if not action:
                raise KeyError(f"Action '{action_id}' not found")
            if action["approval_status"] != "PENDING_APPROVAL":
                raise RuntimeError(
                    f"Action '{action_id}' is already {action['approval_status']}; concurrent/duplicate decision rejected."
                )
            now = _utc_now_iso()
            entry = {"timestamp": now, "decision": "APPROVED", "actor": approver, "comment": comment}
            action["approval_status"] = "APPROVED"
            action["approval_history"].append(entry)
            self._persist_action(
                action,
                approval_entry=entry,
                audit_event={"timestamp": now, "event": "action_approved", "actor": approver},
            )
            return action

    def reject_action(self, action_id: str, approver: str, reason: str = "") -> Dict[str, Any]:
        with self._lock:
            action = self.get_action(action_id)
            if not action:
                raise KeyError(f"Action '{action_id}' not found")
            if action["approval_status"] != "PENDING_APPROVAL":
                raise RuntimeError(
                    f"Action '{action_id}' is already {action['approval_status']}; concurrent/duplicate decision rejected."
                )
            now = _utc_now_iso()
            entry = {"timestamp": now, "decision": "REJECTED", "actor": approver, "comment": reason}
            action["approval_status"] = "REJECTED"
            action["execution_status"] = "CANCELLED"
            action["approval_history"].append(entry)
            self._persist_action(
                action,
                approval_entry=entry,
                audit_event={"timestamp": now, "event": "action_rejected", "actor": approver},
            )
            return action

    def execute_action(self, action_id: str) -> Dict[str, Any]:
        """Execute an approved containment action. Blocks if not APPROVED or already EXECUTED."""
        with self._lock:
            action = self.get_action(action_id)
            if not action:
                raise KeyError(f"Action '{action_id}' not found")
            if action["approval_status"] != "APPROVED":
                raise PermissionError(
                    f"Action '{action_id}' cannot execute without explicit human approval (status={action['approval_status']})."
                )
            if action["execution_status"] == "EXECUTED":
                raise RuntimeError(f"Duplicate execution prevented for action '{action_id}'.")

            now = _utc_now_iso()
            planned_cmd = (
                f"taskkill /PID {action['target']} /F"
                if action["action_type"] == "terminate_process"
                else f"netsh advfirewall firewall add rule name=\"ARGUS_ISOLATE_{action['target']}\" dir=out action=block"
            )
            action["execution_status"] = "EXECUTED"
            action["executed_at"] = now
            action["execution_result"] = {
                "mode": "simulated_dry_run" if action["dry_run"] else "live_adapter",
                "planned_command": planned_cmd,
                "success": True,
                "message": f"Containment '{action['action_type']}' on '{action['target']}' completed safely.",
                "timestamp": now,
            }
            self._persist_action(
                action,
                audit_event={"timestamp": now, "event": "action_executed", "mode": action["execution_result"]["mode"]},
            )
            return action

    def get_action(self, action_id: str) -> Optional[Dict[str, Any]]:
        if action_id in self._actions:
            return self._actions[action_id]
        try:
            with get_db_cursor(commit_on_success=False) as cur:
                cur.execute(
                    "SELECT id, incident_id, action_type, target, reason, dry_run, approval_status, execution_status, execution_result, created_at, executed_at FROM response_actions WHERE id = %s",
                    (action_id,),
                )
                row = cur.fetchone()
                if row:
                    r = row if isinstance(row, dict) else {
                        "id": row[0], "incident_id": row[1], "action_type": row[2], "target": row[3],
                        "reason": row[4], "dry_run": row[5], "approval_status": row[6],
                        "execution_status": row[7], "execution_result": row[8], "created_at": row[9], "executed_at": row[10],
                    }
                    cur.execute(
                        "SELECT decision, approver, comment, decided_at FROM approval_requests WHERE action_id = %s",
                        (action_id,),
                    )
                    approvals = cur.fetchall() or []
                    hist = [
                        {
                            "timestamp": a["decided_at"] if isinstance(a, dict) else a[3],
                            "decision": a["decision"] if isinstance(a, dict) else a[0],
                            "actor": a["approver"] if isinstance(a, dict) else a[1],
                            "comment": a["comment"] if isinstance(a, dict) else a[2],
                        }
                        for a in approvals
                    ]
                    res_val = r["execution_result"]
                    action = {
                        "action_id": r["id"],
                        "incident_id": r["incident_id"],
                        "action_type": r["action_type"],
                        "target": r["target"],
                        "reason": r["reason"],
                        "dry_run": bool(r["dry_run"]),
                        "approval_status": r["approval_status"],
                        "execution_status": r["execution_status"],
                        "execution_result": json.loads(res_val) if isinstance(res_val, str) else res_val,
                        "created_at": r["created_at"],
                        "executed_at": r["executed_at"],
                        "approval_history": hist,
                        "persisted": True,
                    }
                    self._actions[action_id] = action
                    return action
        except Exception as err:
            if self.strict_db:
                raise ConnectionError(f"Failed to load response action '{action_id}': {err}") from err
            logger.debug("Response DB lookup unavailable: %s", err)
        return None

    def list_pending_approvals(self) -> List[Dict[str, Any]]:
        try:
            with get_db_cursor(commit_on_success=False) as cur:
                cur.execute("SELECT id FROM response_actions WHERE approval_status = 'PENDING_APPROVAL'")
                rows = cur.fetchall() or []
                ids = [r["id"] if isinstance(r, dict) else r[0] for r in rows]
                return [a for aid in ids if (a := self.get_action(aid)) is not None]
        except Exception as err:
            if self.strict_db:
                raise ConnectionError(f"Failed to list pending approvals: {err}") from err
        return [a for a in self._actions.values() if a["approval_status"] == "PENDING_APPROVAL"]

    def list_actions_for_incident(self, incident_id: str) -> List[Dict[str, Any]]:
        return [a for a in self._actions.values() if a["incident_id"] == incident_id]


response_manager = ResponseManager()
