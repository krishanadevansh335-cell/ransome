"""
Stage 7: Resolution Verification Service for ARGUS.

Verifies endpoint containment status and checks for continued suspicious
activity before allowing an incident to transition to RESOLVED.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import psutil

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_incident_pids(incident: Dict[str, Any]) -> List[int]:
    pids: set[int] = set()
    inv = incident.get("investigation_summary") or {}
    ioc = inv.get("indicators_of_compromise") or {}
    for p in ioc.get("pids") or []:
        try:
            pids.add(int(p))
        except Exception:
            pass
    ev = incident.get("evidence_ref") or {}
    corrs = ev.get("correlations") or {}
    for p in corrs.get("correlated_pids") or []:
        try:
            pids.add(int(p))
        except Exception:
            pass
    return sorted(pids)


def _extract_containment_timestamp(incident: Dict[str, Any]) -> Optional[str]:
    actions = incident.get("response_actions") or []
    timestamps = [str(a.get("executed_at") or "") for a in actions if a.get("executed_at")]
    if timestamps:
        return max(timestamps)
    return incident.get("updated_at")


class ResolutionVerifier:
    """Independently verifies whether containment resolved the incident."""

    def verify_resolution(
        self,
        incident: Dict[str, Any],
        post_containment_fs_events: Optional[List[Dict[str, Any]]] = None,
        active_malicious_pids: Optional[List[int]] = None,
        containment_confirmed: bool = True,
    ) -> Dict[str, Any]:
        """
        Distinguish CONTAINED, UNRESOLVED, and RESOLVED states.
        Polls live `psutil` PIDs and `monitor_service` FS events by default;
        caller-supplied lists act as marked overrides.
        """
        pid_override = active_malicious_pids is not None
        fs_override = post_containment_fs_events is not None

        if active_malicious_pids is None:
            target_pids = _extract_incident_pids(incident)
            live_pids: List[int] = []
            for pid in target_pids:
                try:
                    if psutil.pid_exists(pid):
                        live_pids.append(pid)
                except Exception:
                    pass
            resolved_pids = live_pids
        else:
            resolved_pids = list(active_malicious_pids)

        if post_containment_fs_events is None:
            cutoff = _extract_containment_timestamp(incident)
            resolved_fs: List[Dict[str, Any]] = []
            try:
                try:
                    from backend.monitor import monitor_service
                except ImportError:
                    from monitor import monitor_service
                recent = monitor_service.get_events(limit=50) or []
                for ev in recent:
                    ts = str(ev.get("timestamp") or "")
                    if not cutoff or (ts and ts >= cutoff):
                        resolved_fs.append(ev)
            except Exception as err:
                logger.debug("Live FS event polling skipped: %s", err)
        else:
            resolved_fs = list(post_containment_fs_events)

        ongoing_fs = len(resolved_fs) > 0
        ongoing_pids = len(resolved_pids) > 0

        if not containment_confirmed:
            status = "VERIFICATION_FAILED"
            summary = "Endpoint containment has not been confirmed."
        elif ongoing_fs or ongoing_pids:
            status = "VERIFICATION_FAILED"
            summary = (
                f"Incomplete containment: residual activity detected "
                f"(fs_events={len(resolved_fs)}, active_pids={len(resolved_pids)})."
            )
        else:
            status = "VERIFIED_RESOLVED"
            summary = "Containment confirmed and no residual suspicious activity detected."

        return {
            "stage": "resolution_verification",
            "incident_id": incident.get("incident_id"),
            "verified_at": _utc_now_iso(),
            "verification_status": status,
            "verification_source": "caller_override" if (pid_override or fs_override) else "live_polling",
            "overrides_applied": {
                "active_malicious_pids": pid_override,
                "post_containment_fs_events": fs_override,
            },
            "containment_confirmed": containment_confirmed,
            "residual_fs_events": len(resolved_fs),
            "residual_malicious_pids": resolved_pids,
            "summary": summary,
        }


resolution_verifier = ResolutionVerifier()
