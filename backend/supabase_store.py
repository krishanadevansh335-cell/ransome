"""
Supabase PostgreSQL + Private Storage persistence layer for ARGUS.

Replaces MySQL/SQLite for cross-laptop state, continuous evidence versioning,
investigation run history, structured agent activity logs, and dual-channel chat.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

try:
    from backend.supabase_client import get_supabase_client
except ImportError:
    from supabase_client import get_supabase_client


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SupabaseStore:
    def __init__(self, client: Optional[Any] = None) -> None:
        self._injected_client = client

    @property
    def client(self) -> Any:
        return self._injected_client if self._injected_client is not None else get_supabase_client()

    def upsert_incident(self, ticket: Dict[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        if idempotency_key:
            existing = (
                self.client.table("incidents")
                .select("*")
                .eq("idempotency_key", idempotency_key)
                .limit(1)
                .execute()
            )
            if existing.data:
                return existing.data[0]

        now = _utc_now_iso()
        row = {
            "incident_id": ticket["incident_id"],
            "idempotency_key": idempotency_key,
            "external_ticket_id": ticket.get("external_ticket_id"),
            "organization_id": ticket.get("organization_id", "default-org"),
            "source": ticket.get("source", "watchdog"),
            "host": (ticket.get("affected_endpoints") or [""])[0] if ticket.get("affected_endpoints") else ticket.get("host", ""),
            "status": ticket.get("status", "NEW"),
            "severity": ticket.get("severity", "medium"),
            "confidence": float(ticket.get("confidence", 0.5)),
            "ransomware_type": ticket.get("ransomware_type"),
            "related_incident_id": ticket.get("related_incident_id"),
            "evidence_version": int(ticket.get("evidence_version", 1)),
            "runbook_version": int(ticket.get("runbook_version", 0)),
            "report_version": int(ticket.get("report_version", 0)),
            "evidence_ref": ticket.get("evidence_ref") or {},
            "investigation_summary": ticket.get("investigation_summary") or {},
            "runbook_execution": ticket.get("runbook_execution") or {},
            "verification_result": ticket.get("verification_result"),
            "closure_override": ticket.get("closure_override"),
            "updated_at": now,
        }
        res = self.client.table("incidents").upsert(row, on_conflict="incident_id").execute()
        return res.data[0] if res.data else row

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        res = self.client.table("incidents").select("*").eq("incident_id", incident_id).limit(1).execute()
        return res.data[0] if res.data else None

    def list_incidents(self, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        q = self.client.table("incidents").select("*").order("created_at", desc=True).limit(limit)
        if status:
            q = q.eq("status", status)
        items = list(q.execute().data or [])
        seen = {i.get("incident_id") for i in items}

        # Also pull employee-side synced tickets from `tickets` table
        try:
            tq = self.client.table("tickets").select("*").order("created_at", desc=True).limit(limit)
            if status:
                tq = tq.eq("status", status)
            for t in tq.execute().data or []:
                inc_id = t.get("ticket_number") or f"TKT-{t.get('id')}"
                if inc_id in seen:
                    continue
                seen.add(inc_id)
                items.append({
                    "incident_id": inc_id,
                    "external_ticket_id": str(t.get("id")),
                    "source": t.get("source") or "employee_endpoint",
                    "host": t.get("host") or t.get("device_id") or "",
                    "affected_endpoints": [t.get("host") or t.get("device_id") or "employee-endpoint"],
                    "status": t.get("status") or "NEW",
                    "severity": str(t.get("severity") or "medium").lower(),
                    "confidence": float(t.get("risk_score") or 0.5),
                    "ransomware_type": t.get("classification"),
                    "evidence_ref": t.get("evidence_json") or t.get("evidence") or {},
                    "investigation_summary": {
                        "title": t.get("title"),
                        "description": t.get("description"),
                        "monitored_path": t.get("monitored_path"),
                    },
                    "response_actions": t.get("recommended_actions_json") or t.get("recommended_actions") or [],
                    "created_at": t.get("created_at"),
                    "updated_at": t.get("updated_at"),
                    "persistence_backend": "supabase",
                    "durable": True,
                })
        except Exception:
            pass
        return items

    def claim_next_incident(self, worker_id: str, lease_seconds: int = 120) -> Optional[Dict[str, Any]]:
        res = self.client.rpc(
            "claim_next_incident",
            {"p_worker_id": worker_id, "p_lease_seconds": lease_seconds},
        ).execute()
        if res.data:
            return res.data[0]

        # Fallback: claim employee-side `tickets` with status = 'SENT_TO_IT_DESK'
        try:
            tq = (
                self.client.table("tickets")
                .select("*")
                .eq("status", "SENT_TO_IT_DESK")
                .order("created_at", desc=False)
                .limit(1)
                .execute()
            )
            if tq.data:
                t = tq.data[0]
                inc_id = t.get("ticket_number") or f"TKT-{t.get('id')}"
                self.client.table("tickets").update(
                    {"status": "IN_PROGRESS", "assigned_to": worker_id}
                ).eq("id", t["id"]).eq("status", "SENT_TO_IT_DESK").execute()
                return self.upsert_incident({
                    "incident_id": inc_id,
                    "external_ticket_id": str(t.get("id")),
                    "source": t.get("source") or "employee_endpoint",
                    "host": t.get("host") or t.get("device_id") or "",
                    "status": "INVESTIGATING",
                    "severity": str(t.get("severity") or "medium").lower(),
                    "confidence": float(t.get("risk_score") or 0.5),
                    "ransomware_type": t.get("classification"),
                    "evidence_ref": t.get("evidence_json") or t.get("evidence") or {},
                })
        except Exception:
            pass
        return None

    def append_detection_event(self, incident_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
        ev_id = event.get("event_id") or f"EVT-{uuid.uuid4().hex[:10].upper()}"
        idem = event.get("idempotency_key") or ev_id
        existing = (
            self.client.table("detection_events")
            .select("*")
            .eq("idempotency_key", idem)
            .limit(1)
            .execute()
        )
        if existing.data:
            return existing.data[0]

        row = {
            "event_id": ev_id,
            "incident_id": incident_id,
            "idempotency_key": idem,
            "source_device": event.get("source_device", "laptop_a"),
            "event_type": event.get("event_type", "FILE_DETECTION"),
            "payload_json": event.get("payload") or event,
            "detected_at": event.get("timestamp") or _utc_now_iso(),
        }
        res = self.client.table("detection_events").insert(row).execute()

        inc = self.get_incident(incident_id)
        if inc and inc.get("status") not in ("CLOSED", "RESOLVED"):
            new_ver = int(inc.get("evidence_version", 1)) + 1
            self.client.table("incidents").update(
                {
                    "evidence_version": new_ver,
                    "status": "INVESTIGATION_REQUIRED",
                    "updated_at": _utc_now_iso(),
                }
            ).eq("incident_id", incident_id).execute()

        return res.data[0] if res.data else row

    def record_evidence_item(
        self,
        incident_id: str,
        filename: str,
        sha256: str,
        size_bytes: int,
        evidence_version: int = 1,
        file_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        storage_path = f"{incident_id}/v{evidence_version}/{filename}"
        if file_bytes is not None:
            self.client.storage.from_("evidence-bundles").upload(
                storage_path,
                file_bytes,
                {"content-type": "application/octet-stream", "upsert": "true"},
            )
        row = {
            "id": ev_id,
            "incident_id": incident_id,
            "evidence_version": evidence_version,
            "item_type": "file",
            "filename": filename,
            "storage_path": storage_path,
            "sha256": sha256,
            "size_bytes": size_bytes,
        }
        res = self.client.table("evidence_items").insert(row).execute()
        return res.data[0] if res.data else row

    def record_investigation_run(
        self,
        incident_id: str,
        evidence_version: int,
        inv_result: Dict[str, Any],
        duration_ms: int = 0,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        run_id = f"RUN-{uuid.uuid4().hex[:10].upper()}"
        row = {
            "run_id": run_id,
            "incident_id": incident_id,
            "evidence_version": evidence_version,
            "verdict": inv_result.get("verdict", "insufficient_evidence"),
            "severity": inv_result.get("severity", "medium"),
            "confidence": float(inv_result.get("confidence_score", inv_result.get("confidence", 0.0))),
            "triggered_rules": inv_result.get("triggered_rules", []),
            "mitre_techniques": inv_result.get("mitre_techniques", []),
            "result_json": inv_result,
            "duration_ms": duration_ms,
            "error": error,
        }
        res = self.client.table("investigation_runs").insert(row).execute()
        return res.data[0] if res.data else row

    def record_agent_activity(
        self,
        incident_id: str,
        agent_name: str,
        tool_name: str,
        operation: str,
        status: str,
        reason: str = "",
        input_refs: Optional[List[str]] = None,
        output_refs: Optional[List[str]] = None,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        act_id = f"ACT-{uuid.uuid4().hex[:10].upper()}"
        now = _utc_now_iso()
        row = {
            "id": act_id,
            "incident_id": incident_id,
            "agent_name": agent_name,
            "tool_name": tool_name,
            "operation": operation,
            "status": status,
            "reason": reason,
            "input_refs": input_refs or [],
            "output_refs": output_refs or [],
            "error": error,
            "started_at": now,
            "completed_at": now if status in ("COMPLETED", "FAILED") else None,
        }
        res = self.client.table("agent_activity").insert(row).execute()
        return res.data[0] if res.data else row

    def record_report(
        self, incident_id: str, report_version: int, pdf_bytes: bytes, sha256: str
    ) -> Dict[str, Any]:
        rep_id = f"REP-{uuid.uuid4().hex[:10].upper()}"
        storage_path = f"{incident_id}/report_v{report_version}.pdf"
        self.client.storage.from_("incident-reports").upload(
            storage_path,
            pdf_bytes,
            {"content-type": "application/pdf", "upsert": "true"},
        )
        row = {
            "id": rep_id,
            "incident_id": incident_id,
            "report_version": report_version,
            "storage_path": storage_path,
            "sha256": sha256,
        }
        res = self.client.table("incident_reports").insert(row).execute()
        return res.data[0] if res.data else row

    def add_ticket_message(
        self, incident_id: str, channel: str, role: str, content: str
    ) -> Dict[str, Any]:
        msg_id = f"MSG-{uuid.uuid4().hex[:10].upper()}"
        row = {
            "id": msg_id,
            "incident_id": incident_id,
            "channel": channel,
            "role": role,
            "content": content,
        }
        res = self.client.table("ticket_messages").insert(row).execute()
        return res.data[0] if res.data else row

    def list_ticket_messages(self, incident_id: str, channel: Optional[str] = None) -> List[Dict[str, Any]]:
        q = self.client.table("ticket_messages").select("*").eq("incident_id", incident_id).order("created_at")
        if channel:
            q = q.eq("channel", channel)
        return q.execute().data or []

    def check_and_store_nonce(self, nonce: str, ttl_seconds: int = 600) -> bool:
        existing = self.client.table("used_nonces").select("nonce").eq("nonce", nonce).limit(1).execute()
        if existing.data:
            return False
        exp = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()
        self.client.table("used_nonces").insert({"nonce": nonce, "expires_at": exp}).execute()
        return True
