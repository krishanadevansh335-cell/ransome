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
}


def triage_threat(
    features: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Any]] = None,
    prediction: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Stage 2 (Identify) Triage Contract.
    Placeholder heuristic that can be replaced by the dedicated triage module later.
    Returns standardized classification into one of the 4 core ransomware types.
    """
    feats = features or {}
    ev = evidence or {}

    avg_entropy = float(feats.get("average_entropy", 0.0) or 0.0)
    renames = float(feats.get("files_renamed", 0) or 0)
    modifications = float(feats.get("files_modified", 0) or 0)
    outbound_spike = bool(ev.get("outbound_network_spike", False) or feats.get("outbound_network_spike", False))
    registry_edit = bool(ev.get("registry_startup_change", False) or feats.get("registry_startup_change", False))
    shadow_tamper = bool(ev.get("shadow_copy_tamper", False) or feats.get("shadow_copy_tamper", False))

    matched_indicators: List[str] = []
    if outbound_spike:
        r_type = "DOUBLE_EXTORTION"
        confidence = 0.89
        matched_indicators = ["Outbound network/exfiltration spike", "Concurrent file activity"]
    elif shadow_tamper:
        r_type = "RAAS"
        confidence = 0.87
        matched_indicators = ["Shadow-copy/backup tampering", "Multi-folder spread pattern"]
    elif registry_edit and avg_entropy < 5.0:
        r_type = "LOCKER_RANSOMWARE"
        confidence = 0.85
        matched_indicators = ["Registry/startup persistence change", "Low file entropy"]
    else:
        r_type = "CRYPTO_RANSOMWARE"
        confidence = 0.91 if (avg_entropy >= 6.5 or renames >= 3 or modifications >= 3) else 0.78
        if avg_entropy >= 6.5:
            matched_indicators.append(f"High average entropy ({avg_entropy:.2f})")
        if renames > 0:
            matched_indicators.append(f"File renames observed ({int(renames)})")
        if modifications > 0:
            matched_indicators.append(f"Rapid file modifications ({int(modifications)})")
        if not matched_indicators:
            matched_indicators.append("Behavioral ransomware signature")

    return {
        "ransomware_type": r_type,
        "display_name": RANSOMWARE_TYPES[r_type],
        "confidence": confidence,
        "matched_indicators": matched_indicators,
        "triage_source": "stub_v1",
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
        r_type = ransomware_type if ransomware_type in RULEBOOKS else "CRYPTO_RANSOMWARE"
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


# Compatibility exports for live monitor, demo showcase, and Stage 8 report
PHASED_RULEBOOKS: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
    ("RaaS" if key == "RAAS" else label): {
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
    phases = PHASED_RULEBOOKS.get(normalized) or PHASED_RULEBOOKS["Crypto-Ransomware"]
    return {
        "ransomware_type": normalized if normalized in PHASED_RULEBOOKS else "Crypto-Ransomware",
        "phases": phases,
    }
