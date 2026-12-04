"""
Stage 3: AI-Powered Incident Investigation Service for ARGUS.

Takes a Stage 2 evidence bundle, condenses it into a token-efficient
investigation context, and produces a structured DFIR verdict via LLM
with a deterministic heuristic fallback.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

VALID_VERDICTS = {"confirmed_ransomware", "suspicious_activity", "false_positive", "insufficient_evidence"}
VALID_SEVERITIES = {"critical", "high", "medium", "low"}

SUSPICIOUS_CMD_TOKENS = (
    "vssadmin",
    "wbadmin",
    "bcdedit",
    "shadowcopy",
    "cipher",
    "powershell",
    "-enc",
    "encrypt",
)

DFIR_SYSTEM_PROMPT = (
    "You are a senior SOC/DFIR analyst investigating a potential ransomware incident. "
    "Analyze the provided telemetry context and respond ONLY with valid JSON containing keys: "
    "verdict (confirmed_ransomware|suspicious_activity|false_positive), "
    "confidence_score (float 0.0-1.0), severity (critical|high|medium|low), "
    "attack_chain_summary (string), mitre_techniques (list of {id, name}), "
    "indicators_of_compromise ({pids, exe_paths, cmdlines, remote_addresses}), "
    "recommended_containment (ordered list of strings), "
    "confirmed_facts (list of strings), ai_hypotheses (list of strings)."
)


def build_investigation_context(evidence_bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Condense a Stage 2 evidence bundle by pruning unrelated idle processes
    while preserving flagged PIDs, their parent-child lineage, active sockets,
    suspicious command lines, and high-signal Windows Event Logs.
    """
    correlations = evidence_bundle.get("correlations") or {}
    proc_section = evidence_bundle.get("processes") or {}
    net_section = evidence_bundle.get("network") or {}
    fs_section = evidence_bundle.get("filesystem") or {}
    win_section = evidence_bundle.get("windows_event_logs") or {}

    processes: List[Dict[str, Any]] = proc_section.get("processes") or []
    children_by_ppid: Dict[Any, List[int]] = (
        proc_section.get("children_by_ppid")
        or proc_section.get("children_by_pid")
        or {}
    )
    connections: List[Dict[str, Any]] = net_section.get("connections") or []

    # Collect seed PIDs of interest
    flagged_pids: Set[int] = set(correlations.get("correlated_pids") or [])
    for sp in correlations.get("suspicious_processes") or []:
        if sp.get("pid") is not None:
            flagged_pids.add(int(sp["pid"]))
    trigger = evidence_bundle.get("trigger_event") or {}
    if trigger.get("pid") is not None:
        flagged_pids.add(int(trigger["pid"]))

    # Also flag processes with suspicious command-line tokens
    by_pid: Dict[int, Dict[str, Any]] = {}
    for p in processes:
        pid = p.get("pid")
        if pid is None:
            continue
        by_pid[int(pid)] = p
        cmd_str = " ".join(str(x) for x in (p.get("cmdline") or [])).lower()
        if any(tok in cmd_str for tok in SUSPICIOUS_CMD_TOKENS):
            flagged_pids.add(int(pid))

    # Expand to include parents and children of flagged PIDs
    retained_pids: Set[int] = set(flagged_pids)
    for pid in list(flagged_pids):
        proc = by_pid.get(pid)
        if proc and proc.get("ppid") is not None:
            retained_pids.add(int(proc["ppid"]))
        for child_pid in children_by_ppid.get(pid, children_by_ppid.get(str(pid), [])) or []:
            retained_pids.add(int(child_pid))

    retained_processes = [
        p for p in processes if p.get("pid") is not None and int(p["pid"]) in retained_pids
    ]

    # Retain sockets belonging to retained PIDs or external connections
    retained_connections = [
        c for c in connections
        if (c.get("pid") is not None and int(c["pid"]) in retained_pids)
        or (c.get("raddr") and not str(c["raddr"]).startswith(("127.0.0.1:", "::1:")))
    ]

    # Retain high/medium severity Windows Event Logs (or up to 15 recent)
    all_events = win_section.get("events") or []
    high_signal_events = [
        e for e in all_events if str(e.get("severity", "")).lower() in ("high", "medium")
    ] or all_events[:15]

    return {
        "endpoint": evidence_bundle.get("endpoint") or {},
        "trigger_event": trigger,
        "correlations": correlations,
        "filesystem_event_count": fs_section.get("count", len(fs_section.get("events") or [])),
        "filesystem_events": (fs_section.get("events") or [])[:25],
        "retained_processes": retained_processes,
        "children_by_ppid": {
            str(k): v for k, v in children_by_ppid.items() if int(k) in retained_pids
        } if children_by_ppid else {},
        "retained_connections": retained_connections,
        "high_signal_event_logs": high_signal_events,
    }


def _assess_evidence_coverage(evidence_bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate Stage 2 evidence completeness for Stage 3 investigation.
    Returns missing_evidence records, deterministic confidence_cap, and whether
    the bundle lacks any usable telemetry.
    """
    ev = evidence_bundle or {}
    fs_sec = ev.get("filesystem") or {}
    proc_sec = ev.get("processes") or {}
    net_sec = ev.get("network") or {}
    win_sec = ev.get("windows_event_logs") or {}
    trigger = ev.get("trigger_event") or {}
    corrs = ev.get("correlations") or {}

    missing: List[Dict[str, str]] = []

    has_fs = bool((fs_sec.get("events") or []) or int(fs_sec.get("count") or 0) > 0)
    if not has_fs:
        missing.append({"field": "filesystem", "reason": str(fs_sec.get("error") or "No filesystem events captured")})

    has_proc = bool((proc_sec.get("processes") or []) or int(proc_sec.get("count") or 0) > 0)
    if not has_proc:
        missing.append({"field": "processes", "reason": str(proc_sec.get("error") or "No process telemetry captured")})

    has_net = bool((net_sec.get("connections") or []) or int(net_sec.get("count") or 0) > 0)
    if not has_net:
        missing.append({"field": "network", "reason": str(net_sec.get("error") or "No network socket telemetry captured")})

    has_win = bool((win_sec.get("events") or []) or int(win_sec.get("count") or 0) > 0)
    if not has_win:
        win_reason = (win_sec.get("errors") or {}).get("reason") if isinstance(win_sec.get("errors"), dict) else None
        missing.append({"field": "windows_event_logs", "reason": str(win_sec.get("error") or win_reason or "No Windows event log entries captured")})

    has_trigger = bool(trigger)
    if not has_trigger:
        missing.append({"field": "trigger_event", "reason": "No trigger event attached"})

    has_corr = bool(
        (corrs.get("correlated_pids") or [])
        or (corrs.get("suspicious_processes") or [])
        or int(corrs.get("external_connections_count") or 0) > 0
    )

    core_present = sum([1 if has_fs else 0, 1 if has_proc else 0, 1 if has_net else 0, 1 if has_win else 0])
    is_stage2_bundle = ev.get("stage") == "evidence_collection" and bool(ev.get("collected_at"))
    has_section_error = any(bool(s.get("error")) for s in (fs_sec, proc_sec, net_sec, win_sec) if isinstance(s, dict))

    is_empty = (core_present == 0 and not has_trigger and not has_corr and (not is_stage2_bundle or has_section_error))
    caps = {0: 0.0 if is_empty else 0.45, 1: 0.65, 2: 0.80, 3: 0.90, 4: 0.99}
    confidence_cap = caps[core_present]

    return {
        "missing_evidence": missing,
        "core_present": core_present,
        "confidence_cap": confidence_cap,
        "is_empty": is_empty,
    }


def _heuristic_fallback(context: Dict[str, Any], coverage: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Deterministic Cyber-Shields-inspired triage fallback when LLM is unavailable."""
    fs_count = int(context.get("filesystem_event_count") or 0)
    correlations = context.get("correlations") or {}
    suspicious_procs = correlations.get("suspicious_processes") or []
    correlated_pids = correlations.get("correlated_pids") or []
    ext_conns = int(correlations.get("external_connections_count") or 0)
    procs = context.get("retained_processes") or []

    cmdlines = [
        " ".join(str(x) for x in (p.get("cmdline") or []))
        for p in procs if p.get("cmdline")
    ]
    has_recovery_tampering = any(
        any(tok in c.lower() for tok in ("vssadmin", "wbadmin", "bcdedit", "shadowcopy"))
        for c in cmdlines
    )

    score = 0.15
    facts: List[str] = []
    mitre: List[Dict[str, str]] = []

    if fs_count >= 10:
        score += 0.30
        facts.append(f"Observed {fs_count} filesystem events in the detection window.")
        mitre.append({"id": "T1486", "name": "Data Encrypted for Impact"})
    elif fs_count > 0:
        score += 0.10
        facts.append(f"Observed {fs_count} filesystem event(s).")

    if suspicious_procs or correlated_pids:
        score += 0.25
        facts.append(f"Correlated {len(correlated_pids)} PID(s) and {len(suspicious_procs)} suspicious executable path(s).")

    if has_recovery_tampering:
        score += 0.25
        facts.append("Detected shadow copy or system recovery tampering command-line indicators.")
        mitre.append({"id": "T1490", "name": "Inhibit System Recovery"})

    if ext_conns > 0:
        score += 0.10
        facts.append(f"Detected {ext_conns} external network connection(s).")
        mitre.append({"id": "T1071", "name": "Application Layer Protocol"})

    cov = coverage or {"missing_evidence": [], "confidence_cap": 0.99, "is_empty": False}
    if cov["is_empty"]:
        return {
            "stage": "incident_investigation",
            "investigated_at": datetime.now(timezone.utc).isoformat(),
            "analysis_source": "heuristic_fallback",
            "verdict": "insufficient_evidence",
            "confidence_score": 0.0,
            "confidence_cap": 0.0,
            "severity": "low",
            "attack_chain_summary": "Insufficient telemetry evidence to evaluate incident verdict.",
            "mitre_techniques": [],
            "indicators_of_compromise": {
                "pids": [],
                "exe_paths": [],
                "cmdlines": [],
                "remote_addresses": [],
            },
            "recommended_containment": [
                "Collect complete Stage 2 evidence bundle before making containment decisions."
            ],
            "confirmed_facts": [],
            "ai_hypotheses": [],
            "missing_evidence": cov["missing_evidence"],
        }

    score = round(min(score, 0.99, float(cov["confidence_cap"])), 2)
    if score >= 0.75:
        verdict, severity = "confirmed_ransomware", "critical"
    elif score >= 0.45:
        verdict, severity = "suspicious_activity", "high"
    else:
        verdict, severity = "false_positive", "low"

    return {
        "stage": "incident_investigation",
        "investigated_at": datetime.now(timezone.utc).isoformat(),
        "analysis_source": "heuristic_fallback",
        "verdict": verdict,
        "confidence_score": score,
        "confidence_cap": float(cov["confidence_cap"]),
        "severity": severity,
        "attack_chain_summary": (
            " | ".join(facts) if facts else "No significant ransomware indicators correlated."
        ),
        "mitre_techniques": mitre,
        "indicators_of_compromise": {
            "pids": sorted({p.get("pid") for p in procs if p.get("pid") is not None}),
            "exe_paths": sorted({p.get("exe") for p in procs if p.get("exe")}),
            "cmdlines": cmdlines,
            "remote_addresses": sorted(
                {c.get("raddr") for c in (context.get("retained_connections") or []) if c.get("raddr")}
            ),
        },
        "recommended_containment": (
            [
                "Isolate affected endpoint from the network pending analyst approval.",
                "Suspend or terminate flagged malicious PID(s).",
                "Preserve volatile memory and Stage 2 evidence bundle for DFIR.",
            ]
            if verdict != "false_positive"
            else ["Continue passive monitoring; no containment required."]
        ),
        "confirmed_facts": facts,
        "ai_hypotheses": [],
        "missing_evidence": cov["missing_evidence"],
    }


def _default_openai_call(context: Dict[str, Any]) -> Dict[str, Any]:
    """Call OpenAI-compatible chat completions API if OPENAI_API_KEY is set."""
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY not configured")

    body = json.dumps(
        {
            "model": os.getenv("ARGUS_LLM_MODEL", "gpt-4o-mini"),
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": DFIR_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(context)},
            ],
            "temperature": 0.1,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1/chat/completions"),
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    content = raw["choices"][0]["message"]["content"]
    return json.loads(content)


def investigate_incident(
    evidence_bundle: Dict[str, Any],
    llm_client: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Investigate a Stage 2 evidence bundle using an LLM client, falling back
    deterministically to heuristic correlation if the LLM is unavailable.
    """
    coverage = _assess_evidence_coverage(evidence_bundle or {})
    context = build_investigation_context(evidence_bundle or {})
    caller = llm_client or _default_openai_call

    try:
        from backend.triage_engine import classify_ransomware_type
    except ImportError:
        from triage_engine import classify_ransomware_type
    triage = classify_ransomware_type(evidence_bundle=evidence_bundle)

    if coverage["is_empty"] and llm_client is None:
        res = _heuristic_fallback(context, coverage=coverage)
        res["ransomware_type"] = triage["ransomware_type"]
        res["triage_confidence"] = triage["confidence"]
        res["matched_indicators"] = triage["matched_indicators"]
        return res

    try:
        parsed = caller(context)
        if not isinstance(parsed, dict):
            raise ValueError("LLM response must be a JSON object")

        verdict = str(parsed.get("verdict", "suspicious_activity")).lower()
        if verdict not in VALID_VERDICTS:
            verdict = "suspicious_activity"
        if coverage["is_empty"]:
            verdict = "insufficient_evidence"

        severity = str(parsed.get("severity", "medium")).lower()
        if severity not in VALID_SEVERITIES:
            severity = "medium"

        conf = float(parsed.get("confidence_score", 0.5))
        conf = round(max(0.0, min(1.0, conf, float(coverage["confidence_cap"]))), 2)

        return {
            "stage": "incident_investigation",
            "investigated_at": datetime.now(timezone.utc).isoformat(),
            "analysis_source": "llm",
            "verdict": verdict,
            "confidence_score": conf,
            "confidence_cap": float(coverage["confidence_cap"]),
            "severity": severity,
            "ransomware_type": triage["ransomware_type"],
            "triage_confidence": triage["confidence"],
            "matched_indicators": triage["matched_indicators"],
            "attack_chain_summary": str(parsed.get("attack_chain_summary", "")),
            "mitre_techniques": parsed.get("mitre_techniques") or [],
            "indicators_of_compromise": parsed.get("indicators_of_compromise") or {},
            "recommended_containment": parsed.get("recommended_containment") or [],
            "confirmed_facts": parsed.get("confirmed_facts") or [],
            "ai_hypotheses": parsed.get("ai_hypotheses") or [],
            "missing_evidence": coverage["missing_evidence"],
        }
    except Exception as err:
        logger.warning("LLM investigation unavailable (%s); using heuristic fallback.", err)
        res = _heuristic_fallback(context, coverage=coverage)
        res["ransomware_type"] = triage["ransomware_type"]
        res["triage_confidence"] = triage["confidence"]
        res["matched_indicators"] = triage["matched_indicators"]
        return res
