"""
Automated Incident Response Rulebook & Triage Contract (Stages 2 & 3).

Stage 2 (Identify): Standardized triage contract (`triage_threat`) that classifies
a detected ransomware threat into one of 4 core types:
  - CRYPTO_RANSOMWARE
  - LOCKER_RANSOMWARE
  - RAAS
  - DOUBLE_EXTORTION

Stage 3 (Respond): Automated background execution of type-specific response
playbooks (Containment, Isolation, Recovery, Reporting) without requiring manual
user intervention. All OS-level containment actions are safely simulated in-app
to comply with project safety rules.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

RANSOMWARE_TYPES = {
    "CRYPTO_RANSOMWARE": "Crypto-Ransomware",
    "LOCKER_RANSOMWARE": "Locker Ransomware",
    "RAAS": "RaaS (Ransomware-as-a-Service)",
    "DOUBLE_EXTORTION": "Modern / Double Extortion",
    "INSUFFICIENT_EVIDENCE": "Insufficient Evidence",
}

# Tailored automated playbooks per ransomware type
RULEBOOKS: Dict[str, List[Dict[str, str]]] = {
    "CRYPTO_RANSOMWARE": [
        {
            "step_id": "crypto_contain_1",
            "phase": "Containment",
            "title": "Halt Rapid File Encryption Activity",
            "action": "Quarantine active behavioral session and flag high-entropy writer process.",
        },
        {
            "step_id": "crypto_isolate_1",
            "phase": "Isolation",
            "title": "Isolate Target Directory & Mapped Shares",
            "action": "Lock monitored folder state and block simulated SMB/network share propagation.",
        },
        {
            "step_id": "crypto_recover_1",
            "phase": "Recovery",
            "title": "Verify Immutable Backup & Shadow Copy Integrity",
            "action": "Snapshot pre-encryption file hashes and verify clean restore point availability.",
        },
        {
            "step_id": "crypto_report_1",
            "phase": "Reporting",
            "title": "Preserve Forensic Evidence & Generate Incident PDF",
            "action": "Archive entropy telemetry, rename velocity logs, and compile incident report.",
        },
    ],
    "LOCKER_RANSOMWARE": [
        {
            "step_id": "locker_contain_1",
            "phase": "Containment",
            "title": "Block Persistence & Registry/Startup Modifications",
            "action": "Flag unauthorized startup/registry key changes and suspend locker session state.",
        },
        {
            "step_id": "locker_isolate_1",
            "phase": "Isolation",
            "title": "Isolate Host UI & Administrative Session",
            "action": "Restrict simulated desktop lock escalation and isolate affected user session.",
        },
        {
            "step_id": "locker_recover_1",
            "phase": "Recovery",
            "title": "Restore Clean Boot & Shell Configuration",
            "action": "Mark clean shell/registry baseline for safe recovery.",
        },
        {
            "step_id": "locker_report_1",
            "phase": "Reporting",
            "title": "Preserve Persistence Artifacts & Generate PDF",
            "action": "Log startup/registry indicators and compile incident report.",
        },
    ],
    "RAAS": [
        {
            "step_id": "raas_contain_1",
            "phase": "Containment",
            "title": "Contain Multi-Folder Affiliate Spread",
            "action": "Quarantine multi-directory propagation and flag affiliate ransom-note patterns.",
        },
        {
            "step_id": "raas_isolate_1",
            "phase": "Isolation",
            "title": "Revoke Lateral Movement & Shadow-Copy Tampering",
            "action": "Isolate host from lateral network segments and block simulated backup deletion.",
        },
        {
            "step_id": "raas_recover_1",
            "phase": "Recovery",
            "title": "Stage Clean Recovery from Offline Snapshots",
            "action": "Verify offline backup integrity and prepare clean environment restore.",
        },
        {
            "step_id": "raas_report_1",
            "phase": "Reporting",
            "title": "Export RaaS IOCs & Generate Incident PDF",
            "action": "Package affiliate IOCs, ransom-note keywords, and compile incident report.",
        },
    ],
    "DOUBLE_EXTORTION": [
        {
            "step_id": "de_contain_1",
            "phase": "Containment",
            "title": "Sever Suspicious Outbound Exfiltration Channel",
            "action": "Block simulated outbound C2/exfiltration spike and halt concurrent encryption.",
        },
        {
            "step_id": "de_isolate_1",
            "phase": "Isolation",
            "title": "Isolate Host & Revoke Active Credentials",
            "action": "Isolate affected endpoint and flag active session tokens for rotation.",
        },
        {
            "step_id": "de_recover_1",
            "phase": "Recovery",
            "title": "Assess Data Exposure & Stage Backup Restore",
            "action": "Catalog potentially staged files and verify clean backup restore points.",
        },
        {
            "step_id": "de_report_1",
            "phase": "Reporting",
            "title": "Generate Breach & Incident Compliance PDF",
            "action": "Document exfiltration telemetry, affected assets, and compile incident report.",
        },
    ],
    "INSUFFICIENT_EVIDENCE": [
        {
            "step_id": "ie_contain_1",
            "phase": "Containment",
            "title": "Preserve Telemetry & Collect Forensic Snapshot",
            "action": "Insufficient evidence to classify ransomware type; trigger read-only Stage 2 evidence capture without containment.",
        },
        {
            "step_id": "ie_isolate_1",
            "phase": "Isolation",
            "title": "Hold Isolation Pending Verification",
            "action": "Keep endpoint online while verifying telemetry anomalies with analyst review.",
        },
        {
            "step_id": "ie_recover_1",
            "phase": "Recovery",
            "title": "Verify Baseline Integrity",
            "action": "Confirm baseline file hashes and host health before closing observation.",
        },
        {
            "step_id": "ie_report_1",
            "phase": "Reporting",
            "title": "Record Inconclusive Triage Event",
            "action": "Log missing evidence fields and audit trace for post-review tracking.",
        },
    ],
}


def _normalize_legacy_evidence(
    features: Optional[Dict[str, Any]],
    evidence: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Translate legacy rulebook boolean hint flags into Stage 2 evidence_bundle shape."""
    feats = features or {}
    ev: Dict[str, Any] = dict(evidence or {})
    outbound_spike = bool(ev.get("outbound_network_spike", False) or feats.get("outbound_network_spike", False))
    registry_edit = bool(ev.get("registry_startup_change", False) or feats.get("registry_startup_change", False))
    shadow_tamper = bool(ev.get("shadow_copy_tamper", False) or feats.get("shadow_copy_tamper", False))

    if outbound_spike:
        corrs = dict(ev.get("correlations") or {})
        corrs["external_connections_count"] = max(int(corrs.get("external_connections_count", 0) or 0), 1)
        ev["correlations"] = corrs
    if shadow_tamper:
        procs_obj = dict(ev.get("processes") or {})
        procs = list(procs_obj.get("processes") or [])
        procs.append({"cmdline": ["vssadmin.exe", "delete", "shadows"]})
        procs_obj["processes"] = procs
        ev["processes"] = procs_obj
    if registry_edit:
        win_obj = dict(ev.get("windows_event_logs") or {})
        events = list(win_obj.get("events") or [])
        events.append({"event_id": 13})
        win_obj["events"] = events
        ev["windows_event_logs"] = win_obj
    return ev


def _to_rulebook_key(ransomware_type: str) -> str:
    """Resolve canonical or legacy ransomware type label to RULEBOOKS key."""
    if ransomware_type in RULEBOOKS:
        return ransomware_type
    try:
        from backend.triage_engine import LEGACY_LABEL_MAP, RansomwareType
    except ImportError:
        from triage_engine import LEGACY_LABEL_MAP, RansomwareType
    for enum_member, legacy_key in LEGACY_LABEL_MAP.items():
        if ransomware_type == enum_member.value or ransomware_type == legacy_key:
            return legacy_key
    if ransomware_type == "RaaS (Ransomware-as-a-Service)":
        return "RAAS"
    return "INSUFFICIENT_EVIDENCE"


def triage_threat(
    features: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Any]] = None,
    prediction: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Stage 2 (Identify) Triage Contract adapter delegating to canonical
    backend.triage_engine.classify_ransomware_type.
    """
    try:
        from backend.triage_engine import LEGACY_LABEL_MAP, RansomwareType, classify_ransomware_type
    except ImportError:
        from triage_engine import LEGACY_LABEL_MAP, RansomwareType, classify_ransomware_type

    norm_ev = _normalize_legacy_evidence(features, evidence)
    res = classify_ransomware_type(features=features, evidence_bundle=norm_ev, alert=prediction)
    canonical = RansomwareType(res["ransomware_type"])
    legacy_key = LEGACY_LABEL_MAP[canonical]

    return {
        "ransomware_type": legacy_key,
        "canonical_type": canonical.value,
        "display_name": RANSOMWARE_TYPES[legacy_key],
        "confidence": res["confidence"],
        "matched_indicators": res["matched_indicators"],
        "label_version": res.get("label_version", "2.0"),
        "triage_source": "triage_engine_v2",
    }


class RulebookExecutor:
    """Manages automated background execution of Response Rulebooks."""

    def __init__(self) -> None:
        self._executions: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def trigger(
        self,
        ransomware_type: str,
        session_id: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
        async_exec: bool = True,
    ) -> Dict[str, Any]:
        r_type = _to_rulebook_key(ransomware_type)
        execution_id = f"rb_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()

        steps = [
            {
                "step_id": s["step_id"],
                "phase": s["phase"],
                "title": s["title"],
                "action": s["action"],
                "status": "PENDING",
                "automated": True,
                "executed_at": None,
                "result_summary": None,
            }
            for s in RULEBOOKS[r_type]
        ]

        record: Dict[str, Any] = {
            "execution_id": execution_id,
            "session_id": session_id,
            "ransomware_type": r_type,
            "display_name": RANSOMWARE_TYPES[r_type],
            "status": "EXECUTING",
            "automated": True,
            "started_at": now,
            "completed_at": None,
            "context": context or {},
            "steps": steps,
        }

        with self._lock:
            self._executions[execution_id] = record
            if session_id:
                self._executions[f"session:{session_id}"] = record

        if async_exec:
            t = threading.Thread(
                target=self._run_steps,
                args=(execution_id,),
                daemon=True,
                name=f"rulebook-{execution_id}",
            )
            t.start()
        else:
            self._run_steps(execution_id)

        return record

    def _run_steps(self, execution_id: str) -> None:
        with self._lock:
            record = self._executions.get(execution_id)
        if not record:
            return

        for idx, step in enumerate(record["steps"]):
            with self._lock:
                step["status"] = "EXECUTING"
            time.sleep(0.15)
            with self._lock:
                step["status"] = "COMPLETED"
                step["executed_at"] = datetime.now(timezone.utc).isoformat()
                step["result_summary"] = f"Auto-executed {step['phase'].lower()} step successfully."

        with self._lock:
            record["status"] = "COMPLETED"
            record["completed_at"] = datetime.now(timezone.utc).isoformat()

        logger.info(
            "Automated rulebook %s (%s) completed all %d steps.",
            execution_id,
            record["ransomware_type"],
            len(record["steps"]),
        )

    def get_execution(self, execution_or_session_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return (
                self._executions.get(execution_or_session_id)
                or self._executions.get(f"session:{execution_or_session_id}")
            )


rulebook_executor = RulebookExecutor()


def _phased_key(key: str, label: str) -> str:
    if key == "RAAS":
        return "RaaS"
    if key == "INSUFFICIENT_EVIDENCE":
        return "INSUFFICIENT_EVIDENCE"
    return label


# Compatibility exports for live monitor, demo showcase, and Stage 8 report
PHASED_RULEBOOKS: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
    _phased_key(key, label): {
        phase: [
            {
                "id": s["step_id"],
                "step": s.get("description") or s.get("title", ""),
                "requires_approval": phase in ("Containment", "Isolation"),
            }
            for s in RULEBOOKS[key]
            if s.get("phase") == phase
        ]
        for phase in ("Containment", "Isolation", "Recovery", "Reporting")
    }
    for key, label in RANSOMWARE_TYPES.items()
}


def get_rulebook_for_type(ransomware_type: str) -> Dict[str, Any]:
    """Return the structured phased response rulebook for a classified ransomware type."""
    normalized = "RaaS" if ransomware_type == "RaaS (Ransomware-as-a-Service)" else ransomware_type
    if normalized not in PHASED_RULEBOOKS:
        key = _to_rulebook_key(normalized)
        normalized = _phased_key(key, RANSOMWARE_TYPES[key])
    phases = PHASED_RULEBOOKS[normalized]
    return {
        "ransomware_type": normalized,
        "phases": phases,
    }
