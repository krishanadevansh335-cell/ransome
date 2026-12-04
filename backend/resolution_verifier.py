"""
Stage 7: Resolution Verification Service for ARGUS.

Verifies endpoint containment status and checks for continued suspicious
activity before allowing an incident to transition to RESOLVED.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ResolutionVerifier:
    """Independently verifies whether containment resolved the incident."""

    def verify_resolution(
        self,
        incident: Dict[str, Any],
        post_containment_fs_events: List[Dict[str, Any]],
        active_malicious_pids: List[int],
        containment_confirmed: bool,
    ) -> Dict[str, Any]:
        """
        Distinguish CONTAINED, UNRESOLVED, and RESOLVED states.
        Never marks an incident RESOLVED merely because an action was requested.
        """
        ongoing_fs = len(post_containment_fs_events) > 0
        ongoing_pids = len(active_malicious_pids) > 0

        if not containment_confirmed:
            status = "VERIFICATION_FAILED"
            summary = "Endpoint containment has not been confirmed."
        elif ongoing_fs or ongoing_pids:
            status = "VERIFICATION_FAILED"
            summary = (
                f"Incomplete containment: residual activity detected "
                f"(fs_events={len(post_containment_fs_events)}, active_pids={len(active_malicious_pids)})."
            )
        else:
            status = "VERIFIED_RESOLVED"
            summary = "Containment confirmed and no residual suspicious activity detected."

        return {
            "stage": "resolution_verification",
            "incident_id": incident.get("incident_id"),
            "verified_at": _utc_now_iso(),
            "verification_status": status,
            "containment_confirmed": containment_confirmed,
            "residual_fs_events": len(post_containment_fs_events),
            "residual_malicious_pids": active_malicious_pids,
            "summary": summary,
        }


resolution_verifier = ResolutionVerifier()
