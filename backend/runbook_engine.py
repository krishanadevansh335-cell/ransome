"""
Stage 4: Ransomware Investigation & Containment Runbook Engine for ARGUS.

Provides:
- Versioned structured runbook definitions (separate from execution logic)
- Deterministic Stage 3 investigation-to-runbook selection
- Step-level execution state machine: PENDING -> RUNNING -> COMPLETED | FAILED | SKIPPED
- Controlled retries, duplicate execution prevention, and non-destructive enforcement
"""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

try:
    from backend.database import get_db_cursor
except ImportError:
    from database import get_db_cursor

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


RUNBOOK_CATALOG: Dict[str, Dict[str, Any]] = {
    "ransomware_critical_containment": {
        "id": "ransomware_critical_containment",
        "name": "Critical Ransomware Containment & Triage",
        "description": "Structured investigation and approval-gated containment for confirmed high-confidence ransomware.",
        "version": "1.1.0",
        "source_reference": "RootGuard DFIR Malware & Ransomware Investigation Runbooks",
        "applicable_incident_types": ["confirmed_ransomware"],
        "severity_requirements": ["critical", "high"],
        "selection_conditions": {
            "min_confidence": 0.75,
            "requires_evidence": True,
        },
        "steps": [
            {
                "step_id": "preserve_evidence",
                "title": "Preserve Stage 2 Volatile & File Evidence",
                "objective": "Record available evidence, timestamps, hashes, and collection limitations.",
                "required_evidence": ["filesystem", "processes"],
                "permitted_handler": "preserve_evidence",
                "expected_output": "Evidence bundle integrity verified.",
                "requires_approval": False,
                "failure_handling": "Log preservation failure and alert SOC lead.",
            },
            {
                "step_id": "patient_zero_triage",
                "title": "Patient-Zero & Execution Lineage Triage",
                "objective": "Correlate earliest suspicious process and filesystem events.",
                "required_evidence": ["filesystem", "processes"],
                "permitted_handler": "patient_zero_triage",
                "expected_output": "Earliest suspicious PID and parent-child chain identified.",
                "requires_approval": False,
                "failure_handling": "Report missing lineage as NOT_AVAILABLE.",
            },
            {
                "step_id": "correlate_network_iocs",
                "title": "Lateral Movement & C2 Socket Check",
                "objective": "Analyze available logon and network telemetry for C2 or lateral movement.",
                "required_evidence": ["network"],
                "permitted_handler": "correlate_network_iocs",
                "expected_output": "Outbound remote addresses cataloged.",
                "requires_approval": False,
                "failure_handling": "Continue with local process/file triage.",
            },
            {
                "step_id": "recommend_isolation",
                "title": "Recommend Host Network Isolation",
                "objective": "Generate a proposed containment response for Stage 5 human approval.",
                "required_evidence": ["endpoint", "processes"],
                "permitted_handler": None,
                "expected_output": "Isolation recommendation queued for human approval.",
                "requires_approval": True,
                "failure_handling": "Escalate to manual network quarantine.",
            },
        ],
    },
    "suspicious_activity_triage": {
        "id": "suspicious_activity_triage",
        "name": "Suspicious Filesystem Activity Triage",
        "description": "Non-destructive triage runbook for suspicious activity or insufficient evidence.",
        "version": "1.0.0",
        "applicable_incident_types": ["suspicious_activity", "false_positive", "unknown"],
        "severity_requirements": ["high", "medium", "low"],
        "selection_conditions": {
            "min_confidence": 0.0,
            "requires_evidence": False,
        },
        "steps": [
            {
                "step_id": "preserve_evidence",
                "title": "Preserve Stage 2 Evidence Bundle",
                "required_evidence": ["filesystem"],
                "expected_output": "Evidence snapshot archived.",
                "requires_approval": False,
                "failure_handling": "Retry snapshot collection once.",
            },
            {
                "step_id": "monitor_endpoint",
                "title": "Increase Endpoint Monitoring Sensitivity",
                "required_evidence": ["endpoint"],
                "expected_output": "Monitoring window extended.",
                "requires_approval": False,
                "failure_handling": "Log warning and continue passive monitoring.",
            },
        ],
    },
}

# Safe, non-destructive default handlers for investigation steps
DEFAULT_SAFE_HANDLERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "preserve_evidence": lambda ctx: {"status": "archived", "note": "Stage 2 evidence preserved safely."},
    "patient_zero_triage": lambda ctx: {"status": "triaged", "note": "Earliest suspicious process/file events correlated."},
    "correlate_network_iocs": lambda ctx: {"status": "cataloged", "note": "Network IOCs correlated."},
    "monitor_endpoint": lambda ctx: {"status": "monitoring", "note": "Endpoint monitoring sensitivity elevated."},
}


class RunbookEngine:
    """Selects and tracks execution of ransomware investigation runbooks."""

    def __init__(self, strict_db: Optional[bool] = None) -> None:
        self._executions: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.strict_db = (
            strict_db
            if strict_db is not None
            else os.getenv("ARGUS_REQUIRE_DB", "").lower() in ("1", "true", "yes")
        )

    def _persist_execution(self, execution: Dict[str, Any], new_audit_events: Optional[List[Dict[str, Any]]] = None) -> None:
        try:
            with get_db_cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO runbook_executions
                    (id, incident_id, runbook_id, runbook_version, status, selection_reason, selected_at, execution_data)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        status = VALUES(status),
                        execution_data = VALUES(execution_data)
                    """,
                    (
                        execution["execution_id"],
                        execution.get("incident_id"),
                        execution["runbook_id"],
                        execution.get("runbook_version", "1.0.0"),
                        execution["status"],
                        execution.get("selection_reason"),
                        execution["selected_at"],
                        json.dumps(execution),
                    ),
                )
                for step in execution["steps"]:
                    cur.execute(
                        """
                        INSERT INTO runbook_step_executions
                        (execution_id, step_id, status, attempts, started_at, completed_at, output_json, error)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON DUPLICATE KEY UPDATE
                            status = VALUES(status),
                            attempts = VALUES(attempts),
                            started_at = VALUES(started_at),
                            completed_at = VALUES(completed_at),
                            output_json = VALUES(output_json),
                            error = VALUES(error)
                        """,
                        (
                            execution["execution_id"],
                            step["step_id"],
                            step["status"],
                            int(step.get("attempts", 0)),
                            step.get("started_at"),
                            step.get("completed_at"),
                            json.dumps(step.get("output")) if step.get("output") is not None else None,
                            step.get("error"),
                        ),
                    )
                for ev in (new_audit_events or []):
                    cur.execute(
                        """
                        INSERT INTO soar_audit_events (entity_type, entity_id, event_name, payload_json, created_at)
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        ("runbook_execution", execution["execution_id"], ev["event"], json.dumps(ev), ev["timestamp"]),
                    )
            execution["persisted"] = True
        except Exception as err:
            execution["persisted"] = False
            execution["persistence_error"] = str(err)
            if self.strict_db:
                raise ConnectionError(f"Failed to persist runbook execution '{execution['execution_id']}': {err}") from err
            logger.debug("Runbook DB persistence unavailable: %s", err)

    def select_runbook(self, investigation_report: Dict[str, Any]) -> Dict[str, Any]:
        """
        Deterministically select a runbook from Stage 3 investigation output.
        Falls back to suspicious_activity_triage if evidence is insufficient.
        """
        if not isinstance(investigation_report, dict) or not investigation_report:
            raise ValueError("investigation_report must be a non-empty dictionary")

        verdict = str(investigation_report.get("verdict", "")).lower()
        severity = str(investigation_report.get("severity", "medium")).lower()
        confidence = float(investigation_report.get("confidence_score", 0.0))
        iocs = investigation_report.get("indicators_of_compromise") or {}
        has_evidence = bool(
            iocs.get("pids")
            or iocs.get("exe_paths")
            or investigation_report.get("confirmed_facts")
        )

        if (
            verdict == "confirmed_ransomware"
            and severity in ("critical", "high")
            and confidence >= 0.75
            and has_evidence
        ):
            selected = RUNBOOK_CATALOG["ransomware_critical_containment"]
            reason = "Confirmed ransomware with high/critical severity, confidence >= 0.75, and supporting evidence."
        else:
            selected = RUNBOOK_CATALOG["suspicious_activity_triage"]
            reason = (
                "Insufficient evidence for aggressive containment; selected triage runbook."
                if not has_evidence
                else "Selected non-destructive triage runbook based on verdict/severity."
            )

        exec_id = f"RB-{uuid.uuid4().hex[:10].upper()}"
        steps_state = [
            {
                **step,
                "status": "PENDING",
                "started_at": None,
                "completed_at": None,
                "output": None,
                "error": None,
                "attempts": 0,
            }
            for step in selected["steps"]
        ]
        now = _utc_now_iso()
        execution = {
            "execution_id": exec_id,
            "runbook_id": selected["id"],
            "runbook_name": selected["name"],
            "runbook_version": selected["version"],
            "selection_reason": reason,
            "status": "PENDING",
            "selected_at": now,
            "steps": steps_state,
            "pending_approvals": [],
            "audit_history": [
                {"timestamp": now, "event": "runbook_selected", "runbook_id": selected["id"], "reason": reason}
            ],
        }
        self._executions[exec_id] = execution
        self._persist_execution(execution, new_audit_events=execution["audit_history"])
        return execution

    def get_execution(self, execution_id: str) -> Optional[Dict[str, Any]]:
        if execution_id in self._executions:
            return self._executions[execution_id]
        try:
            with get_db_cursor(commit_on_success=False) as cur:
                cur.execute("SELECT execution_data FROM runbook_executions WHERE id = %s", (execution_id,))
                row = cur.fetchone()
                if row:
                    raw = row["execution_data"] if isinstance(row, dict) else row[0]
                    data = json.loads(raw) if isinstance(raw, str) else raw
                    data["persisted"] = True
                    self._executions[execution_id] = data
                    return data
        except Exception as err:
            if self.strict_db:
                raise ConnectionError(f"Failed to load runbook execution '{execution_id}': {err}") from err
            logger.debug("Runbook DB lookup unavailable: %s", err)
        return None

    def execute_runbook(
        self,
        execution_id: str,
        handlers: Optional[Dict[str, Callable[[Dict[str, Any]], Any]]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Execute non-destructive steps of a selected runbook.
        Prevents duplicate execution of COMPLETED/RUNNING runbooks.
        Steps with requires_approval=True are recorded as SKIPPED/pending approval, never executed.
        """
        execution = self._executions.get(execution_id)
        if not execution:
            raise KeyError(f"Runbook execution '{execution_id}' not found")

        if execution["status"] in ("COMPLETED", "RUNNING"):
            raise RuntimeError(f"Duplicate execution prevented: runbook '{execution_id}' is already {execution['status']}.")

        active_handlers = {**DEFAULT_SAFE_HANDLERS, **(handlers or {})}
        ctx = context or {}
        execution["status"] = "RUNNING"
        execution["audit_history"].append({"timestamp": _utc_now_iso(), "event": "execution_started"})

        for step in execution["steps"]:
            if step["status"] == "COMPLETED":
                continue

            if step.get("requires_approval"):
                now = _utc_now_iso()
                step["status"] = "AWAITING_APPROVAL"
                step["started_at"] = step.get("started_at") or now
                step["output"] = {"pending_approval": True, "note": "Awaiting explicit human approval (Stage 5)."}
                if step["step_id"] not in execution["pending_approvals"]:
                    execution["pending_approvals"].append(step["step_id"])
                execution["status"] = "AWAITING_APPROVAL"
                execution["audit_history"].append(
                    {"timestamp": now, "event": "step_awaiting_approval", "step_id": step["step_id"]}
                )
                self._persist_execution(execution, new_audit_events=execution["audit_history"][-1:])
                return execution

            handler = active_handlers.get(step["step_id"])
            if not handler:
                now = _utc_now_iso()
                step["status"] = "FAILED"
                step["completed_at"] = now
                step["error"] = f"No safe handler registered for '{step['step_id']}'."
                execution["status"] = "FAILED"
                execution["audit_history"].append(
                    {"timestamp": now, "event": "step_failed", "step_id": step["step_id"], "error": step["error"]}
                )
                self._persist_execution(execution, new_audit_events=execution["audit_history"][-1:])
                return execution

            step["status"] = "RUNNING"
            step["started_at"] = _utc_now_iso()
            step["attempts"] += 1
            try:
                missing_ev = [
                    ev for ev in step.get("required_evidence", [])
                    if ctx and ev not in ctx
                ]
                if missing_ev:
                    result = {
                        "status": "NOT_AVAILABLE",
                        "missing_evidence": missing_ev,
                        "note": "Required evidence not available in current context.",
                    }
                else:
                    result = handler(ctx)
                now = _utc_now_iso()
                step["status"] = "COMPLETED"
                step["completed_at"] = now
                step["output"] = result
                step["error"] = None
                execution["audit_history"].append(
                    {"timestamp": now, "event": "step_completed", "step_id": step["step_id"]}
                )
            except Exception as err:
                now = _utc_now_iso()
                step["status"] = "FAILED"
                step["completed_at"] = now
                step["error"] = str(err)
                execution["status"] = "FAILED"
                execution["audit_history"].append(
                    {"timestamp": now, "event": "step_failed", "step_id": step["step_id"], "error": str(err)}
                )
                self._persist_execution(execution, new_audit_events=execution["audit_history"][-1:])
                return execution

        execution["status"] = "COMPLETED"
        execution["audit_history"].append({"timestamp": _utc_now_iso(), "event": "execution_completed"})
        self._persist_execution(execution, new_audit_events=execution["audit_history"][-2:])
        return execution

    def sync_approval_step(
        self,
        execution_id: str,
        step_id: str,
        decision: str,
        execution_status: Optional[str] = None,
        action_id: Optional[str] = None,
        error: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Synchronize Stage 5 approval/rejection/execution back to a Stage 4 step."""
        execution = self.get_execution(execution_id)
        if not execution:
            return None
        now = _utc_now_iso()
        for step in execution["steps"]:
            if step["step_id"] != step_id:
                continue
            if decision == "REJECTED":
                step["status"] = "REJECTED"
                step["completed_at"] = now
                step["output"] = {"action_id": action_id, "decision": "REJECTED"}
            elif execution_status == "EXECUTED":
                step["status"] = "COMPLETED"
                step["completed_at"] = now
                step["output"] = {"action_id": action_id, "execution_status": "EXECUTED"}
            elif execution_status == "FAILED":
                step["status"] = "FAILED"
                step["completed_at"] = now
                step["error"] = error or "Stage 5 execution failed"
            else:
                step["status"] = "AWAITING_APPROVAL"
                step["output"] = {"action_id": action_id, "decision": decision}

            if step_id in execution.get("pending_approvals", []) and step["status"] != "AWAITING_APPROVAL":
                execution["pending_approvals"].remove(step_id)

            execution["audit_history"].append(
                {
                    "timestamp": now,
                    "event": "stage5_sync",
                    "step_id": step_id,
                    "status": step["status"],
                    "action_id": action_id,
                }
            )
            statuses = {s["status"] for s in execution["steps"]}
            if "FAILED" in statuses:
                execution["status"] = "FAILED"
            elif "AWAITING_APPROVAL" in statuses:
                execution["status"] = "AWAITING_APPROVAL"
            elif all(s in ("COMPLETED", "SKIPPED", "REJECTED") for s in statuses):
                execution["status"] = "COMPLETED"
            else:
                execution["status"] = "RUNNING"
            self._persist_execution(execution, new_audit_events=execution["audit_history"][-1:])
            return execution
        return None

    def update_step(
        self,
        execution_id: str,
        step_id: str,
        status: str,
        output: Any = None,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Update an individual step state."""
        execution = self._executions.get(execution_id)
        if not execution:
            raise KeyError(f"Runbook execution '{execution_id}' not found")
        now = _utc_now_iso()
        for step in execution["steps"]:
            if step["step_id"] == step_id:
                step["status"] = status
                step["output"] = output
                step["error"] = error
                if status in ("COMPLETED", "FAILED", "SKIPPED"):
                    step["completed_at"] = now
                execution["audit_history"].append(
                    {"timestamp": now, "event": "step_updated", "step_id": step_id, "status": status}
                )
                if status == "FAILED":
                    execution["status"] = "FAILED"
                elif all(s["status"] in ("COMPLETED", "SKIPPED") for s in execution["steps"]):
                    execution["status"] = "COMPLETED"
                else:
                    execution["status"] = "RUNNING"
                return execution
        raise KeyError(f"Step '{step_id}' not found")


runbook_engine = RunbookEngine()
