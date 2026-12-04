"""
Stage 2 Identify Layer: 4-Type Ransomware Triage Engine for ARGUS.

Classifies detected ransomware activity into one of four core categories:
- Crypto-Ransomware
- Locker Ransomware
- RaaS (Ransomware-as-a-Service)
- Modern / Double Extortion

Does NOT modify or replace ml_model/.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


RANSOMWARE_TYPES = (
    "Crypto-Ransomware",
    "Locker Ransomware",
    "RaaS",
    "Modern / Double Extortion",
)


def classify_ransomware_type(
    features: Optional[Dict[str, Any]] = None,
    evidence_bundle: Optional[Dict[str, Any]] = None,
    alert: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Score and classify a detected threat into one of the 4 ransomware types.
    Returns: ransomware_type, confidence (0.0-1.0), matched_indicators (list[str]).
    """
    feats = features or {}
    ev = evidence_bundle or {}
    al = alert or {}

    avg_entropy = float(feats.get("average_entropy", 0.0) or 0.0)
    max_entropy = float(feats.get("maximum_entropy", 0.0) or 0.0)
    files_renamed = int(feats.get("files_renamed", 0) or 0)
    files_modified = int(feats.get("files_modified", 0) or 0)
    renames_per_sec = float(feats.get("renames_per_second", 0.0) or 0.0)
    unique_dirs = int(feats.get("unique_directories", 0) or 0)

    correlations = ev.get("correlations") or {}
    ext_conns = int(correlations.get("external_connections_count", 0) or 0)
    procs = (ev.get("processes") or {}).get("processes") or []
    cmdlines = " ".join(" ".join(str(x) for x in (p.get("cmdline") or [])) for p in procs).lower()
    win_events = (ev.get("windows_event_logs") or {}).get("events") or []

    scores: Dict[str, float] = {t: 0.0 for t in RANSOMWARE_TYPES}
    indicators: Dict[str, List[str]] = {t: [] for t in RANSOMWARE_TYPES}

    # 1. Crypto-Ransomware signals
    if max_entropy >= 7.2 or avg_entropy >= 6.8:
        scores["Crypto-Ransomware"] += 0.40
        indicators["Crypto-Ransomware"].append(f"High file entropy (avg={avg_entropy:.2f}, max={max_entropy:.2f})")
    if files_renamed >= 5 or renames_per_sec >= 0.5:
        scores["Crypto-Ransomware"] += 0.35
        indicators["Crypto-Ransomware"].append(f"Rapid file rename/encryption burst (renamed={files_renamed})")
    if files_modified >= 5:
        scores["Crypto-Ransomware"] += 0.15
        indicators["Crypto-Ransomware"].append(f"Mass file modification activity (modified={files_modified})")

    # 2. Modern / Double Extortion signals
    if ext_conns > 0:
        scores["Modern / Double Extortion"] += 0.45
        indicators["Modern / Double Extortion"].append(f"Suspicious outbound external network connections ({ext_conns})")
    if any(tok in cmdlines for tok in ("rclone", "megasync", "curl", "invoke-webrequest", "exfil")):
        scores["Modern / Double Extortion"] += 0.35
        indicators["Modern / Double Extortion"].append("Potential data staging/exfiltration command-line tool detected")

    # 3. RaaS signals
    if any(tok in cmdlines for tok in ("vssadmin", "wbadmin", "bcdedit", "shadowcopy")):
        scores["RaaS"] += 0.45
        indicators["RaaS"].append("Shadow-copy / backup tampering command detected (T1490)")
    if unique_dirs >= 3 or (files_renamed >= 10 and ext_conns > 0):
        scores["RaaS"] += 0.30
        indicators["RaaS"].append("Rapid multi-folder / automated affiliate encryption pattern")

    # 4. Locker Ransomware signals
    if max_entropy < 6.5 and files_renamed < 3:
        scores["Locker Ransomware"] += 0.30
        indicators["Locker Ransomware"].append("Low file entropy without mass encryption")
    if any(int(e.get("event_id") or 0) == 13 for e in win_events) or any(
        tok in cmdlines for tok in ("winlogon", "userinit", "runonce", "reg add")
    ):
        scores["Locker Ransomware"] += 0.45
        indicators["Locker Ransomware"].append("Registry/startup persistence or UI lock modification indicator")

    # Pick highest scoring type (default Crypto-Ransomware if tied/empty)
    best_type = max(RANSOMWARE_TYPES, key=lambda t: (scores[t], t == "Crypto-Ransomware"))
    best_score = round(min(max(scores[best_type], 0.35), 0.99), 2)
    matched = indicators[best_type] or [
        str(al.get("title") or "Behavioral ransomware indicators matched")
    ]

    return {
        "ransomware_type": best_type,
        "confidence": best_score,
        "matched_indicators": matched,
    }
