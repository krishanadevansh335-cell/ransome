"""
Stage 3 Respond Layer: Phased Incident Response Rulebook Engine for ARGUS.

Maps each of the 4 ransomware types to a structured, step-by-step playbook
grouped by phase: Containment, Isolation, Recovery, and Reporting.
"""

from __future__ import annotations

from typing import Any, Dict, List


PHASED_RULEBOOKS: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
    "Crypto-Ransomware": {
        "Containment": [
            {"id": "crypto-1", "step": "Terminate encrypting process(es) after human approval", "requires_approval": True},
            {"id": "crypto-2", "step": "Suspend affected user session and lock local write handles", "requires_approval": True},
        ],
        "Isolation": [
            {"id": "crypto-3", "step": "Isolate host from SMB/network shares to stop lateral encryption", "requires_approval": True},
        ],
        "Recovery": [
            {"id": "crypto-4", "step": "Verify clean immutable backups and restore encrypted files", "requires_approval": False},
            {"id": "crypto-5", "step": "Validate shadow copy integrity before unlocking host", "requires_approval": False},
        ],
        "Reporting": [
            {"id": "crypto-6", "step": "Preserve Stage 2 SHA-256 evidence bundle and export PDF report", "requires_approval": False},
        ],
    },
    "Locker Ransomware": {
        "Containment": [
            {"id": "locker-1", "step": "Terminate rogue UI/shell lock binary via safe remote session", "requires_approval": True},
            {"id": "locker-2", "step": "Inspect and revert Winlogon/RunOnce registry persistence keys", "requires_approval": True},
        ],
        "Isolation": [
            {"id": "locker-3", "step": "Quarantine endpoint network interface pending credential reset", "requires_approval": True},
        ],
        "Recovery": [
            {"id": "locker-4", "step": "Boot into clean recovery/safe mode and rotate local/domain credentials", "requires_approval": False},
        ],
        "Reporting": [
            {"id": "locker-5", "step": "Archive registry/event log evidence and notify SOC lead", "requires_approval": False},
        ],
    },
    "RaaS": {
        "Containment": [
            {"id": "raas-1", "step": "Block shadow-copy deletion tools (vssadmin/wbadmin) and kill affiliate PID", "requires_approval": True},
            {"id": "raas-2", "step": "Revoke compromised service/admin tokens", "requires_approval": True},
        ],
        "Isolation": [
            {"id": "raas-3", "step": "Isolate affected subnet/host and disable lateral RPC/WMI/SMB", "requires_approval": True},
        ],
        "Recovery": [
            {"id": "raas-4", "step": "Restore from offline/immutable backups after verifying zero persistence", "requires_approval": False},
        ],
        "Reporting": [
            {"id": "raas-5", "step": "Preserve IOCs/affiliate notes and generate full DFIR report", "requires_approval": False},
        ],
    },
    "Modern / Double Extortion": {
        "Containment": [
            {"id": "double-1", "step": "Immediately block outbound C2/exfiltration IPs at host firewall", "requires_approval": True},
            {"id": "double-2", "step": "Terminate exfiltration & encryption processes", "requires_approval": True},
        ],
        "Isolation": [
            {"id": "double-3", "step": "Full network isolation and disable cloud/VPN egress credentials", "requires_approval": True},
        ],
        "Recovery": [
            {"id": "double-4", "step": "Audit accessed data repositories and restore from clean backups", "requires_approval": False},
        ],
        "Reporting": [
            {"id": "double-5", "step": "Document potential data exfiltration scope for legal/compliance notification", "requires_approval": False},
        ],
    },
}


def get_rulebook_for_type(ransomware_type: str) -> Dict[str, Any]:
    """Return the structured phased response rulebook for a classified ransomware type."""
    phases = PHASED_RULEBOOKS.get(ransomware_type) or PHASED_RULEBOOKS["Crypto-Ransomware"]
    return {
        "ransomware_type": ransomware_type if ransomware_type in PHASED_RULEBOOKS else "Crypto-Ransomware",
        "phases": phases,
    }
