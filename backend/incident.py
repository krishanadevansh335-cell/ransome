"""
Consolidated Incident Investigation, Evidence Correlation & Telemetry Module (`backend/incident.py`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from backend.incident_investigator import investigate_incident
    from backend.incident_manager import incident_manager
    from backend.supabase_client import is_supabase_configured
    from backend.supabase_store import SupabaseStore
except ImportError:
    from incident_investigator import investigate_incident
    from incident_manager import incident_manager
    from supabase_client import is_supabase_configured
    from supabase_store import SupabaseStore


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def get_device_metrics(device_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Fetch latest device_metrics from Supabase and mark stale if >30s old."""
    if not is_supabase_configured():
        return []
    try:
        client = SupabaseStore().client
        q = client.table("device_metrics").select("*")
        if device_id:
            q = q.eq("device_id", device_id)
        rows = q.execute().data or []
        now = datetime.now(timezone.utc)
        out = []
        for r in rows:
            dt = _parse_iso(r.get("collected_at"))
            age_s = (now - dt).total_seconds() if dt else None
            out.append({
                **r,
                "age_seconds": round(age_s, 1) if age_s is not None else None,
                "stale": True if age_s is None or age_s > 30.0 else False,
            })
        return out
    except Exception:
        return []


def get_consolidated_incident(incident_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve and correlate incident, evidence, timeline, and device_metrics."""
    inc = None
    if is_supabase_configured():
        try:
            store = SupabaseStore()
            inc = store.get_incident(incident_id)
            if not inc:
                for item in store.list_incidents(limit=100):
                    if item.get("incident_id") == incident_id:
                        inc = item
                        break
        except Exception:
            inc = None

    if not inc:
        inc = incident_manager.get_incident(incident_id)
    if not inc:
        return None

    ev_ref = inc.get("evidence_ref") or {}
    if isinstance(ev_ref, str):
        import json
        try:
            ev_ref = json.loads(ev_ref)
        except Exception:
            ev_ref = {}
    if not isinstance(ev_ref, dict):
        ev_ref = {}
    inv = inc.get("investigation_summary") or {}
    if not inv.get("verdict") and ev_ref:
        inv = investigate_incident(ev_ref)

    host = inc.get("host") or (inc.get("affected_endpoints") or [""])[0]
    metrics = get_device_metrics(host or None)

    return {
        "incident_id": inc.get("incident_id"),
        "status": inc.get("status"),
        "severity": inc.get("severity"),
        "confidence": inc.get("confidence"),
        "ransomware_type": inc.get("ransomware_type"),
        "host": host,
        "source": inc.get("source"),
        "created_at": inc.get("created_at"),
        "updated_at": inc.get("updated_at"),
        "evidence_ref": ev_ref,
        "investigation_summary": inv,
        "runbook_execution": inc.get("runbook_execution") or {},
        "response_actions": inc.get("response_actions") or [],
        "verification_result": inc.get("verification_result"),
        "device_metrics": metrics,
        "missing_evidence": inv.get("missing_evidence", []),
    }
