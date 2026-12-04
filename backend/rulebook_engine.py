"""
Thin compatibility adapter for Automated Incident Response Rulebook & Triage Contract (T1.4).

Single source of truth now lives in `backend/runbook_engine.py`.
"""

from __future__ import annotations

try:
    from backend.runbook_engine import (
        PHASED_RULEBOOKS,
        RANSOMWARE_TYPES,
        RULEBOOKS,
        RulebookExecutor,
        get_rulebook_for_type,
        rulebook_executor,
        triage_threat,
    )
except ImportError:
    from runbook_engine import (
        PHASED_RULEBOOKS,
        RANSOMWARE_TYPES,
        RULEBOOKS,
        RulebookExecutor,
        get_rulebook_for_type,
        rulebook_executor,
        triage_threat,
    )

__all__ = [
    "PHASED_RULEBOOKS",
    "RANSOMWARE_TYPES",
    "RULEBOOKS",
    "RulebookExecutor",
    "get_rulebook_for_type",
    "rulebook_executor",
    "triage_threat",
]
