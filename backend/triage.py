"""
Incident Prioritization, Urgency & Triage Recommendations (`backend/triage.py`).
"""

from __future__ import annotations

from typing import Any, Dict, List

try:
    from backend.incident_manager import incident_manager
    from backend.supabase_client import is_supabase_configured
    from backend.supabase_store import SupabaseStore
    from backend.runbook_engine import triage_threat
except ImportError:
    from incident_manager import incident_manager
    from supabase_client import is_supabase_configured
    from supabase_store import SupabaseStore
    from runbook_engine import triage_threat

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "guarded": 2, "low": 1}


def list_prioritized_triage(limit: int = 50) -> List[Dict[str, Any]]:
    """Return prioritized incident queue with urgency, impact, and triage recommendations."""
    items: List[Dict[str, Any]] = []
    if is_supabase_configured():
        try:
            items = SupabaseStore().list_incidents(limit=limit)
        except Exception:
            items = incident_manager.list_incidents()
    else:
        items = incident_manager.list_incidents()

    enriched: List[Dict[str, Any]] = []
    for inc in items:
        sev = str(inc.get("severity") or "medium").lower()
        conf = float(inc.get("confidence") or 0.5)
        ev_ref = inc.get("evidence_ref")
        if not isinstance(ev_ref, dict):
            ev_ref = {}
        triage_res = triage_threat(
            features={"risk_score": conf * 100.0 if conf <= 1.0 else conf},
            evidence=ev_ref,
        )
        enriched.append({
            "incident_id": inc.get("incident_id"),
            "status": inc.get("status"),
            "severity": sev,
            "priority": "P1" if sev == "critical" else "P2" if sev == "high" else "P3",
            "risk_score": conf,
            "classification": inc.get("ransomware_type") or triage_res.get("ransomware_type"),
            "host": inc.get("host") or (inc.get("affected_endpoints") or [""])[0],
            "source": inc.get("source") or "watchdog",
            "created_at": inc.get("created_at"),
            "updated_at": inc.get("updated_at"),
            "urgency": "Immediate" if sev in ("critical", "high") else "Standard",
            "triage_recommendation": triage_res.get("recommended_action", "Investigate evidence bundle"),
            "false_positive_indicator": conf < 0.4,
        })

    enriched.sort(
        key=lambda x: (_SEVERITY_RANK.get(x["severity"], 0), float(x["risk_score"])),
        reverse=True,
    )
    return enriched
