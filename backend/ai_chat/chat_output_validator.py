"""Deterministic post-checks for local AI chat responses."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Set

INCIDENT_ID_RE = re.compile(r"\bINC-[A-Z0-9-]+\b")
EVIDENCE_ID_RE = re.compile(r"\b(?:EV|ART|ACT)-[A-Z0-9-]+\b")
SHELL_CMD_RE = re.compile(
    r"(?i)\b(?:powershell(?:\.exe)?|cmd(?:\.exe)?|vssadmin|wbadmin|bcdedit|rm\s+-rf|del\s+/f|taskkill|stop-process)\b"
)


def validate_chat_response(
    answer_text: str,
    valid_incident_ids: Iterable[str],
    valid_evidence_ids: Iterable[str],
) -> Dict[str, Any]:
    """
    Deterministically validate chat output:
    - Flag any cited incident/evidence IDs not present in the grounded context.
    - Flag any shell/PowerShell commands as non-executable advisory text only.
    """
    valid_inc: Set[str] = {str(x) for x in valid_incident_ids if x}
    valid_ev: Set[str] = {str(x) for x in valid_evidence_ids if x}

    cited_inc = set(INCIDENT_ID_RE.findall(answer_text or ""))
    cited_ev = set(EVIDENCE_ID_RE.findall(answer_text or ""))

    fabricated_inc = sorted(cited_inc - valid_inc)
    fabricated_ev = sorted(cited_ev - valid_ev)
    shell_warnings: List[str] = []
    if SHELL_CMD_RE.search(answer_text or ""):
        shell_warnings.append(
            "Response mentions system/shell commands; shown as non-executable advisory text only. Use Stage 5 approval."
        )

    return {
        "answer": answer_text,
        "valid": len(fabricated_inc) == 0 and len(fabricated_ev) == 0,
        "fabricated_incident_ids": fabricated_inc,
        "fabricated_evidence_ids": fabricated_ev,
        "shell_command_warnings": shell_warnings,
    }
