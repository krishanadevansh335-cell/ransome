"""
AI-Assisted Incident Analysis & Defensive Recommendations (`backend/analysis.py`).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

try:
    from backend.incident import get_consolidated_incident
    from backend.runbook_engine import runbook_engine
except ImportError:
    from incident import get_consolidated_incident
    from runbook_engine import runbook_engine


def analyze_incident(incident_id: str) -> Optional[Dict[str, Any]]:
    """Build structured analysis combining observed evidence, MITRE ATT&CK, and runbook."""
    data = get_consolidated_incident(incident_id)
    if not data:
        return None

    inv = data.get("investigation_summary") or {}
    runbook = data.get("runbook_execution") or {}
    if not runbook and inv.get("verdict"):
        try:
            runbook = runbook_engine.select_runbook(inv)
        except Exception:
            runbook = {}

    return {
        "incident_id": data["incident_id"],
        "summary": inv.get("root_cause_summary") or inv.get("title") or "Pending Stage 3 investigation.",
        "verdict": inv.get("verdict", "insufficient_evidence"),
        "severity": data.get("severity", "medium"),
        "confidence": data.get("confidence", 0.0),
        "triggered_rules": inv.get("triggered_rules", []),
        "mitre_techniques": inv.get("mitre_techniques", []),
        "missing_evidence": data.get("missing_evidence", []),
        "recommended_runbook": runbook,
        "false_positive_assessment": "Low likelihood" if float(data.get("confidence") or 0) >= 0.69 else "Requires analyst review",
        "recovery_criteria": "Stage 7 endpoint verification must report PASSED before closure.",
    }
