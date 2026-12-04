"""
Stage 2 Identify Layer: Canonical 4-Type Ransomware Triage Engine for ARGUS.

Classifies detected ransomware activity into one of four core categories
(or INSUFFICIENT_EVIDENCE when evidence is missing):
- Crypto-Ransomware
- Locker Ransomware
- RaaS
- Modern / Double Extortion
- INSUFFICIENT_EVIDENCE

Does NOT modify or replace ml_model/.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional


class RansomwareType(str, Enum):
    CRYPTO_RANSOMWARE = "Crypto-Ransomware"
    LOCKER_RANSOMWARE = "Locker Ransomware"
    RAAS = "RaaS"
    DOUBLE_EXTORTION = "Modern / Double Extortion"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


RANSOMWARE_TYPES = (
    RansomwareType.CRYPTO_RANSOMWARE.value,
    RansomwareType.LOCKER_RANSOMWARE.value,
    RansomwareType.RAAS.value,
    RansomwareType.DOUBLE_EXTORTION.value,
)

LEGACY_LABEL_MAP: Dict[RansomwareType, str] = {
    RansomwareType.CRYPTO_RANSOMWARE: "CRYPTO_RANSOMWARE",
    RansomwareType.LOCKER_RANSOMWARE: "LOCKER_RANSOMWARE",
    RansomwareType.RAAS: "RAAS",
    RansomwareType.DOUBLE_EXTORTION: "DOUBLE_EXTORTION",
    RansomwareType.INSUFFICIENT_EVIDENCE: "INSUFFICIENT_EVIDENCE",
}


def classify_ransomware_type(
    features: Optional[Dict[str, Any]] = None,
    evidence_bundle: Optional[Dict[str, Any]] = None,
    alert: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Score and classify a detected threat into one of the 4 ransomware types.

    Minimum-evidence gate: if there are no observed file events, no entropy
    samples, and no process/network/event-log evidence, returns
    INSUFFICIENT_EVIDENCE with confidence 0.0.
    The low-entropy Locker rule only counts when observed file events exist and
    at least one non-zero entropy sample was measured.
    """
    feats = features or {}
    ev = evidence_bundle or {}
    al = alert or {}

    avg_entropy = float(feats.get("average_entropy", 0.0) or 0.0)
    max_entropy = float(feats.get("maximum_entropy", 0.0) or 0.0)
    files_created = int(feats.get("files_created", 0) or 0)
    files_modified = int(feats.get("files_modified", 0) or 0)
    files_deleted = int(feats.get("files_deleted", 0) or 0)
    files_renamed = int(feats.get("files_renamed", 0) or 0)
    events_observed = int(feats.get("events_observed", 0) or 0)
    total_file_events = max(events_observed, files_created + files_modified + files_deleted + files_renamed)
    renames_per_sec = float(feats.get("renames_per_second", 0.0) or 0.0)
    unique_dirs = int(feats.get("unique_directories", 0) or 0)

    correlations = ev.get("correlations") or {}
    ext_conns = int(correlations.get("external_connections_count", 0) or 0)
    procs = (ev.get("processes") or {}).get("processes") or []
    cmdlines = " ".join(" ".join(str(x) for x in (p.get("cmdline") or [])) for p in procs).lower()
    win_events = (ev.get("windows_event_logs") or {}).get("events") or []

    has_entropy_sample = (avg_entropy > 0.0 or max_entropy > 0.0)
    has_forensic_signals = bool(ext_conns > 0 or procs or win_events)

    if total_file_events == 0 and not has_entropy_sample and not has_forensic_signals and unique_dirs == 0:
        return {
            "ransomware_type": RansomwareType.INSUFFICIENT_EVIDENCE.value,
            "confidence": 0.0,
            "matched_indicators": [],
            "label_version": "2.0",
        }

    scores: Dict[str, float] = {t: 0.0 for t in RANSOMWARE_TYPES}
    indicators: Dict[str, List[str]] = {t: [] for t in RANSOMWARE_TYPES}

    # 1. Crypto-Ransomware signals
    if max_entropy >= 7.2 or avg_entropy >= 6.8:
        scores[RansomwareType.CRYPTO_RANSOMWARE.value] += 0.40
        indicators[RansomwareType.CRYPTO_RANSOMWARE.value].append(
            f"High file entropy (avg={avg_entropy:.2f}, max={max_entropy:.2f})"
        )
    if files_renamed >= 5 or renames_per_sec >= 0.5:
        scores[RansomwareType.CRYPTO_RANSOMWARE.value] += 0.35
        indicators[RansomwareType.CRYPTO_RANSOMWARE.value].append(
            f"Rapid file rename/encryption burst (renamed={files_renamed})"
        )
    if files_modified >= 5:
        scores[RansomwareType.CRYPTO_RANSOMWARE.value] += 0.15
        indicators[RansomwareType.CRYPTO_RANSOMWARE.value].append(
            f"Mass file modification activity (modified={files_modified})"
        )

    # 2. Modern / Double Extortion signals
    if ext_conns > 0:
        scores[RansomwareType.DOUBLE_EXTORTION.value] += 0.45
        indicators[RansomwareType.DOUBLE_EXTORTION.value].append(
            f"Suspicious outbound external network connections ({ext_conns})"
        )
    if any(tok in cmdlines for tok in ("rclone", "megasync", "curl", "invoke-webrequest", "exfil")):
        scores[RansomwareType.DOUBLE_EXTORTION.value] += 0.35
        indicators[RansomwareType.DOUBLE_EXTORTION.value].append(
            "Potential data staging/exfiltration command-line tool detected"
        )

    # 3. RaaS signals
    if any(tok in cmdlines for tok in ("vssadmin", "wbadmin", "bcdedit", "shadowcopy")):
        scores[RansomwareType.RAAS.value] += 0.45
        indicators[RansomwareType.RAAS.value].append(
            "Shadow-copy / backup tampering command detected (T1490)"
        )
    if unique_dirs >= 3 or (files_renamed >= 10 and ext_conns > 0):
        scores[RansomwareType.RAAS.value] += 0.30
        indicators[RansomwareType.RAAS.value].append(
            "Rapid multi-folder / automated affiliate encryption pattern"
        )

    # 4. Locker Ransomware signals (requires observed file events + entropy sample for low-entropy rule)
    if total_file_events > 0 and has_entropy_sample and max_entropy < 6.5 and files_renamed < 3:
        scores[RansomwareType.LOCKER_RANSOMWARE.value] += 0.30
        indicators[RansomwareType.LOCKER_RANSOMWARE.value].append(
            "Low file entropy without mass encryption"
        )
    if any(int(e.get("event_id") or 0) == 13 for e in win_events) or any(
        tok in cmdlines for tok in ("winlogon", "userinit", "runonce", "reg add")
    ):
        scores[RansomwareType.LOCKER_RANSOMWARE.value] += 0.45
        indicators[RansomwareType.LOCKER_RANSOMWARE.value].append(
            "Registry/startup persistence or UI lock modification indicator"
        )

    best_type = max(RANSOMWARE_TYPES, key=lambda t: (scores[t], t == RansomwareType.CRYPTO_RANSOMWARE.value))
    if scores[best_type] <= 0.0:
        return {
            "ransomware_type": RansomwareType.INSUFFICIENT_EVIDENCE.value,
            "confidence": 0.0,
            "matched_indicators": [],
            "label_version": "2.0",
        }

    best_score = round(min(max(scores[best_type], 0.35), 0.99), 2)
    matched = indicators[best_type] or [str(al.get("title") or "Behavioral ransomware indicators matched")]

    return {
        "ransomware_type": best_type,
        "confidence": best_score,
        "matched_indicators": matched,
        "label_version": "2.0",
    }
