"""
Stage 3: Deterministic Investigation & Analysis Rulebook (with optional LLM enrichment)
for ARGUS (`backend/incident_investigator.py`).

Evaluates a forensic evidence_bundle through four deterministic stages:
  1. Evidence Completeness & Confidence Cap
  2. Deterministic Correlation Rules (5 rule groups)
  3. MITRE ATT&CK Technique Mapping
  4. Structured Output Contract (backward-compatible legacy verdicts + additive
     canonical_verdict / rulebook_v1 fields, with optional Ollama/OpenAI/Gemini enrichment)
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Canonical & Legacy Constants / Taxonomies
# ---------------------------------------------------------------------------

VALID_VERDICTS = {
    "confirmed_ransomware",
    "suspicious_activity",
    "false_positive",
    "insufficient_evidence",
}
VALID_SEVERITIES = {"critical", "high", "medium", "low"}

TO_LEGACY_VERDICT = {
    "confirmed_ransomware": "confirmed_ransomware",
    "ransomware": "confirmed_ransomware",
    "malicious": "confirmed_ransomware",
    "suspicious_activity": "suspicious_activity",
    "suspicious": "suspicious_activity",
    "false_positive": "false_positive",
    "benign": "false_positive",
    "clean": "false_positive",
    "insufficient_evidence": "insufficient_evidence",
}

TO_CANONICAL_VERDICT = {
    "confirmed_ransomware": "ransomware",
    "ransomware": "ransomware",
    "suspicious_activity": "suspicious",
    "suspicious": "suspicious",
    "false_positive": "benign",
    "benign": "benign",
    "insufficient_evidence": "insufficient_evidence",
}

FEATURE_KEYS = (
    "average_entropy",
    "maximum_entropy",
    "files_created",
    "files_modified",
    "files_deleted",
    "files_renamed",
    "destructive_activity_ratio",
    "most_common_extension",
)

SUSPICIOUS_EXTENSIONS = {
    ".locked",
    ".enc",
    ".crypt",
    ".encrypted",
    ".crypted",
    ".crypto",
    ".locky",
    ".wncry",
    ".ryuk",
    ".conti",
    ".lockbit",
    ".blackcat",
    ".ransom",
}

DECOY_TOKENS = ("_rg_decoy", "decoy", "canary")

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

SHADOW_TAMPER_PHRASES = (
    "vssadmin delete shadows",
    "vssadmin resize shadowstorage",
    "wmic shadowcopy delete",
    "wbadmin delete",
    "delete catalog",
    "bcdedit /set",
    "recoveryenabled no",
    "bootstatuspolicy ignoreallfailures",
    "remove-vssshadowcopy",
    "shadowcopy delete",
    "delete shadows",
    "vss_delete",
    "shadow_delete",
    "shadow_tamper",
    "backup_tamper",
)

SHADOW_TAMPER_PRIMARY_TOKENS = ("vssadmin", "wbadmin", "shadowcopy", "bcdedit")
SHADOW_TAMPER_ACTION_TOKENS = (
    "delete",
    "resize",
    "remove",
    "clear",
    "disable",
    "ignoreallfailures",
    "recoveryenabled",
    "no",
    "quiet",
    "tamper",
    "inhibit",
    "stop",
)

PERSISTENCE_KEY_TOKENS = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\winlogon",
    "\\image file execution options",
    "\\startup",
    "\\policies\\system",
    "disabletaskmgr",
    "legalnoticecaption",
    "userinit",
    "shell",
    "schtasks",
    "startup_folder",
    "autostart",
)

PERSISTENCE_EVENT_TYPES = {
    "registry_edit",
    "registry_set",
    "registry_modify",
    "registry_create",
    "registry_value_set",
    "startup_modify",
    "startup_create",
    "persistence",
    "autostart",
    "reg_set",
}

SYSMON_REGISTRY_EVENT_IDS = {12, 13, 14}

OUTBOUND_ANOMALY_TYPES = {
    "outbound_spike",
    "anomalous_outbound",
    "exfiltration",
    "exfil_spike",
    "c2_spike",
    "c2_beacon",
    "new_external_endpoint",
    "suspicious_outbound",
    "high_outbound_volume",
}

RULE_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "RULE_CRYPTO_BURST": {
        "name": "Encryption Burst",
        "weight": 0.40,
        "mitre": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
    },
    "RULE_DECOY_HIT": {
        "name": "Honeypot Tripwire",
        "weight": 0.45,
        "mitre": [{"id": "T1083", "name": "File and Directory Discovery"}],
    },
    "RULE_SHADOW_TAMPER": {
        "name": "Backup / Recovery Tampering",
        "weight": 0.35,
        "mitre": [{"id": "T1490", "name": "Inhibit System Recovery"}],
    },
    "RULE_PERSISTENCE_LOCK": {
        "name": "Persistence / Locker",
        "weight": 0.25,
        "mitre": [{"id": "T1547", "name": "Boot or Logon Autostart Execution"}],
    },
    "RULE_OUTBOUND_EXFIL": {
        "name": "Exfiltration / C2 Spike",
        "weight": 0.25,
        "mitre": [
            {"id": "T1071", "name": "Application Layer Protocol"},
            {"id": "T1041", "name": "Exfiltration Over C2 Channel"},
        ],
    },
}

DFIR_SYSTEM_PROMPT = (
    "You are a senior SOC/DFIR analyst investigating a potential ransomware incident. "
    "You are given condensed telemetry and deterministic rulebook findings. "
    "Respond ONLY with valid JSON containing keys: "
    "verdict (confirmed_ransomware|suspicious_activity|false_positive|insufficient_evidence), "
    "confidence_score (float 0.0-1.0), severity (critical|high|medium|low), "
    "attack_chain_summary (string), mitre_techniques (list of {id, name}), "
    "indicators_of_compromise ({pids, exe_paths, cmdlines, remote_addresses}), "
    "recommended_containment (ordered list of strings), "
    "confirmed_facts (list of strings), ai_hypotheses (list of strings)."
)


# ---------------------------------------------------------------------------
# Internal Helpers & Signal Normalization
# ---------------------------------------------------------------------------

def _safe_float(value: Any, default: Optional[float] = None) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _normalize_ext(ext: Any) -> str:
    if not ext:
        return ""
    s = str(ext).strip().lower()
    if not s:
        return ""
    return s if s.startswith(".") else f".{s}"


def _extract_ext_from_path(path: Any) -> str:
    if not path:
        return ""
    base = os.path.basename(str(path).strip())
    _, ext = os.path.splitext(base)
    return _normalize_ext(ext)


def _stringify_cmdline(cmdline: Any) -> str:
    if cmdline is None:
        return ""
    if isinstance(cmdline, (list, tuple)):
        return " ".join(str(x) for x in cmdline if x is not None)
    return str(cmdline)


def _is_external_address(addr: Any) -> bool:
    if not addr:
        return False
    raw = str(addr).strip()
    if not raw:
        return False

    host = raw
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]

    lower_host = host.lower()
    if lower_host in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "::", "*"):
        return False

    try:
        ip_obj = ipaddress.ip_address(host)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return not lower_host.endswith((".local", ".internal", ".lan", ".home"))


def _section_has_error(section: Any) -> Optional[str]:
    if not isinstance(section, dict):
        return None
    if section.get("error"):
        return str(section["error"])
    errors = section.get("errors")
    if isinstance(errors, dict) and errors.get("reason"):
        return str(errors["reason"])
    if isinstance(errors, list) and errors:
        return str(errors[0])
    return None


def _extract_normalized_signals(evidence_bundle: Dict[str, Any]) -> Dict[str, Any]:
    ev = evidence_bundle or {}

    raw_features = ev.get("features") if isinstance(ev.get("features"), dict) else {}
    features: Dict[str, Any] = {}
    for key in FEATURE_KEYS:
        if key in raw_features and raw_features[key] is not None:
            features[key] = raw_features[key]
        elif key in ev and ev[key] is not None:
            features[key] = ev[key]

    raw_pred = ev.get("prediction")
    if raw_pred is None and "prediction" in raw_features:
        raw_pred = raw_features.get("prediction")

    pred_label: Optional[str] = None
    pred_prob: Optional[float] = _safe_float(
        ev.get("ransomware_probability", raw_features.get("ransomware_probability"))
    )

    if isinstance(raw_pred, dict):
        lbl = raw_pred.get("label") or raw_pred.get("prediction") or raw_pred.get("class")
        if lbl is not None:
            pred_label = str(lbl).strip().lower()
        if pred_prob is None:
            pred_prob = _safe_float(
                raw_pred.get("ransomware_probability") or raw_pred.get("probability")
            )
    elif raw_pred is not None and str(raw_pred).strip() != "":
        if isinstance(raw_pred, bool):
            pred_label = "ransomware" if raw_pred else "benign"
        elif isinstance(raw_pred, (int, float)):
            pred_label = "ransomware" if int(raw_pred) == 1 else "benign"
        else:
            pred_label = str(raw_pred).strip().lower()

    fs_sec = ev.get("filesystem") if isinstance(ev.get("filesystem"), dict) else {}
    fs_events: List[Dict[str, Any]] = list(fs_sec.get("events") or [])
    fs_count = max(_safe_int(fs_sec.get("count"), 0), len(fs_events))

    proc_ctx = ev.get("process_context")
    proc_sec = ev.get("processes") if isinstance(ev.get("processes"), dict) else {}
    sysmon_raw = ev.get("sysmon_events")
    win_sec = ev.get("windows_event_logs") if isinstance(ev.get("windows_event_logs"), dict) else {}
    layer6a = ev.get("layer6a")
    trigger = ev.get("trigger_event") if isinstance(ev.get("trigger_event"), dict) else {}
    correlations = ev.get("correlations") if isinstance(ev.get("correlations"), dict) else {}

    processes: List[Dict[str, Any]] = []
    if isinstance(proc_sec.get("processes"), list):
        processes.extend(proc_sec["processes"])
    if isinstance(proc_ctx, dict):
        if isinstance(proc_ctx.get("processes"), list):
            processes.extend(proc_ctx["processes"])
        elif proc_ctx.get("pid") or proc_ctx.get("cmdline") or proc_ctx.get("name"):
            processes.append(proc_ctx)
    elif isinstance(proc_ctx, list):
        processes.extend(p for p in proc_ctx if isinstance(p, dict))

    sysmon_events: List[Dict[str, Any]] = []
    if isinstance(sysmon_raw, list):
        sysmon_events.extend(e for e in sysmon_raw if isinstance(e, dict))
    elif isinstance(sysmon_raw, dict):
        if isinstance(sysmon_raw.get("events"), list):
            sysmon_events.extend(e for e in sysmon_raw["events"] if isinstance(e, dict))
        elif sysmon_raw and not _section_has_error(sysmon_raw):
            sysmon_events.append(sysmon_raw)
    if isinstance(proc_ctx, dict) and isinstance(proc_ctx.get("sysmon_events"), list):
        sysmon_events.extend(e for e in proc_ctx["sysmon_events"] if isinstance(e, dict))

    win_events: List[Dict[str, Any]] = list(win_sec.get("events") or [])

    net_ctx = ev.get("network_context")
    net_sec = ev.get("network") if isinstance(ev.get("network"), dict) else {}
    net_events_raw = ev.get("network_events")

    connections: List[Dict[str, Any]] = list(net_sec.get("connections") or [])
    network_events: List[Dict[str, Any]] = []

    if isinstance(net_events_raw, list):
        network_events.extend(e for e in net_events_raw if isinstance(e, dict))
    elif isinstance(net_events_raw, dict):
        if isinstance(net_events_raw.get("events"), list):
            network_events.extend(e for e in net_events_raw["events"] if isinstance(e, dict))
        if isinstance(net_events_raw.get("connections"), list):
            connections.extend(c for c in net_events_raw["connections"] if isinstance(c, dict))
        if net_events_raw and not _section_has_error(net_events_raw):
            network_events.append(net_events_raw)

    if isinstance(net_ctx, dict):
        if isinstance(net_ctx.get("events"), list):
            network_events.extend(e for e in net_ctx["events"] if isinstance(e, dict))
        if isinstance(net_ctx.get("connections"), list):
            connections.extend(c for c in net_ctx["connections"] if isinstance(c, dict))
        if net_ctx and not _section_has_error(net_ctx) and not net_ctx.get("events") and not net_ctx.get("connections"):
            network_events.append(net_ctx)
    elif isinstance(net_ctx, list):
        network_events.extend(e for e in net_ctx if isinstance(e, dict))

    layer6b = ev.get("layer6b")
    pre_existing_scan = ev.get("pre_existing_scan")

    return {
        "features": features,
        "pred_label": pred_label,
        "pred_prob": pred_prob,
        "fs_sec": fs_sec,
        "fs_events": fs_events,
        "fs_count": fs_count,
        "proc_ctx": proc_ctx,
        "proc_sec": proc_sec,
        "processes": processes,
        "sysmon_raw": sysmon_raw,
        "sysmon_events": sysmon_events,
        "win_sec": win_sec,
        "win_events": win_events,
        "layer6a": layer6a,
        "net_ctx": net_ctx,
        "net_sec": net_sec,
        "net_events_raw": net_events_raw,
        "connections": connections,
        "network_events": network_events,
        "layer6b": layer6b,
        "pre_existing_scan": pre_existing_scan,
        "trigger": trigger,
        "correlations": correlations,
    }


def _collect_decoy_hits(signals: Dict[str, Any]) -> List[str]:
    hits: List[str] = []
    layer6b = signals["layer6b"]

    def _inspect_hit_entry(entry: Any) -> None:
        if isinstance(entry, str):
            low = entry.lower()
            if any(tok in low for tok in DECOY_TOKENS):
                hits.append(entry)
        elif isinstance(entry, dict):
            status = str(entry.get("status", "")).lower()
            if status in ("clean", "untouched", "ok", "intact"):
                return
            path = str(
                entry.get("file")
                or entry.get("path")
                or entry.get("file_path")
                or entry.get("target")
                or entry.get("decoy_file")
                or ""
            )
            action = str(
                entry.get("action")
                or entry.get("event")
                or entry.get("event_type")
                or entry.get("operation")
                or "modified"
            )
            if path and any(tok in path.lower() for tok in DECOY_TOKENS):
                hits.append(f"{path} ({action})")
            elif entry.get("triggered") or entry.get("hit") or entry.get("modified"):
                hits.append(f"{path or 'layer6b_decoy'} ({action})")

    if isinstance(layer6b, list):
        for item in layer6b:
            _inspect_hit_entry(item)
    elif isinstance(layer6b, dict):
        if layer6b.get("triggered") or layer6b.get("decoy_hit") or layer6b.get("canary_triggered"):
            target = (
                layer6b.get("file")
                or layer6b.get("path")
                or layer6b.get("decoy_file")
                or "honeypot_decoy"
            )
            hits.append(f"{target} (triggered)")

        hit_count = _safe_int(layer6b.get("hit_count") or layer6b.get("decoy_hits"), 0)
        if hit_count > 0 and not hits:
            hits.append(f"layer6b reported {hit_count} decoy hit(s)")

        for list_key in ("hits", "events", "modified_files", "alerts", "canary_hits", "triggered_files"):
            entries = layer6b.get(list_key)
            if isinstance(entries, list):
                for item in entries:
                    _inspect_hit_entry(item)

    for ev_item in signals["fs_events"] + ([signals["trigger"]] if signals["trigger"] else []):
        if not isinstance(ev_item, dict):
            continue
        path = str(
            ev_item.get("path")
            or ev_item.get("src_path")
            or ev_item.get("dest_path")
            or ev_item.get("file_path")
            or ""
        )
        if path and any(tok in path.lower() for tok in DECOY_TOKENS):
            action = str(ev_item.get("event_type") or ev_item.get("action") or "accessed")
            hits.append(f"{path} ({action})")

    return list(dict.fromkeys(hits))


# ---------------------------------------------------------------------------
# Step 1 — Evidence Completeness & Confidence Cap
# ---------------------------------------------------------------------------

def _assess_evidence_coverage(evidence_bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 1: Verify Stage 2 & extended telemetry sections, record missing_evidence
    preserving canonical Stage 2 field names (filesystem, processes, network,
    windows_event_logs, trigger_event), evaluate insufficient-evidence gate,
    and compute deterministic confidence_cap.
    """
    ev = evidence_bundle or {}
    signals = _extract_normalized_signals(ev)
    missing: List[Dict[str, str]] = []

    feat = signals["features"]
    feature_file_ops = (
        _safe_int(feat.get("files_created"), 0)
        + _safe_int(feat.get("files_modified"), 0)
        + _safe_int(feat.get("files_deleted"), 0)
        + _safe_int(feat.get("files_renamed"), 0)
    )
    decoy_hits = _collect_decoy_hits(signals)

    # 1. filesystem (or ML behavioral features)
    fs_err = _section_has_error(signals["fs_sec"])
    has_fs = (signals["fs_count"] > 0 or bool(feat)) and fs_err is None
    if not has_fs:
        missing.append({
            "field": "filesystem",
            "reason": fs_err or "No filesystem events or behavioral features captured.",
        })

    # 2. processes (processes, process_context, or sysmon_events)
    proc_err = (
        _section_has_error(signals["proc_ctx"])
        or _section_has_error(signals["proc_sec"])
        or _section_has_error(signals["sysmon_raw"])
    )
    proc_count = max(
        _safe_int(signals["proc_sec"].get("count"), 0),
        len(signals["processes"]),
        len(signals["sysmon_events"]),
    )
    has_proc = proc_count > 0 and proc_err is None
    if not has_proc:
        missing.append({
            "field": "processes",
            "reason": proc_err or "No process or Sysmon telemetry captured.",
        })

    # 3. network (network, network_context, or network_events)
    net_err = (
        _section_has_error(signals["net_ctx"])
        or _section_has_error(signals["net_sec"])
        or _section_has_error(signals["net_events_raw"])
    )
    net_count = max(
        _safe_int(signals["net_sec"].get("count"), 0),
        len(signals["connections"]),
        len(signals["network_events"]),
    )
    has_net = net_count > 0 and net_err is None
    if not has_net:
        missing.append({
            "field": "network",
            "reason": net_err or "No network connection or socket telemetry captured.",
        })

    # 4. windows_event_logs (or layer6a / layer6b)
    win_err = _section_has_error(signals["win_sec"])
    win_count = max(_safe_int(signals["win_sec"].get("count"), 0), len(signals["win_events"]))
    has_win = (win_count > 0 or bool(signals["layer6b"]) or bool(signals["layer6a"])) and win_err is None
    if not has_win:
        missing.append({
            "field": "windows_event_logs",
            "reason": win_err or "No Windows event logs or Layer 6 telemetry captured.",
        })

    # 5. trigger_event (or ML prediction)
    has_trigger = bool(signals["trigger"]) or (signals["pred_label"] is not None) or (signals["pred_prob"] is not None)
    if not has_trigger:
        missing.append({
            "field": "trigger_event",
            "reason": "Missing triggering alert event or ML prediction metadata.",
        })

    file_event_total = max(signals["fs_count"], feature_file_ops, len(decoy_hits))
    process_event_total = max(proc_count, len(signals["win_events"]))
    ext_corr_count = _safe_int(signals["correlations"].get("external_connections_count"), 0)
    network_event_total = max(net_count, ext_corr_count)

    is_empty = (
        not ev
        or (file_event_total == 0 and process_event_total == 0 and network_event_total == 0)
    )

    core_present = sum([has_fs, has_proc, has_net, has_win])
    if is_empty:
        confidence_cap = 0.0
    elif core_present == 0:
        confidence_cap = 0.35
    else:
        # 4/4 -> 1.0, 3/4 -> 0.85, 2/4 -> 0.75, 1/4 -> 0.65
        cap_table = {4: 1.0, 3: 0.85, 2: 0.75, 1: 0.65}
        confidence_cap = cap_table.get(core_present, 0.65)
        if not has_net or not has_proc:
            confidence_cap = min(confidence_cap, 0.65)

    return {
        "missing_evidence": missing,
        "present_sections": core_present,
        "confidence_cap": round(confidence_cap, 2),
        "is_empty": is_empty,
    }


# ---------------------------------------------------------------------------
# Step 2 — Deterministic Correlation Rules
# ---------------------------------------------------------------------------

def _evaluate_correlation_rules(signals: Dict[str, Any]) -> List[Dict[str, Any]]:
    matched_rules: List[Dict[str, Any]] = []
    feat = signals["features"]

    avg_entropy = _safe_float(feat.get("average_entropy"))
    max_entropy = _safe_float(feat.get("maximum_entropy"))
    files_modified = _safe_int(feat.get("files_modified"), 0)
    files_renamed = _safe_int(feat.get("files_renamed"), 0)
    common_ext = _normalize_ext(feat.get("most_common_extension"))

    fs_suspicious_exts: Set[str] = set()
    fs_renames = 0
    fs_mods = 0
    for fe in signals["fs_events"]:
        if not isinstance(fe, dict):
            continue
        etype = str(fe.get("event_type") or fe.get("action") or "").lower()
        if "rename" in etype or "move" in etype:
            fs_renames += 1
        elif "modif" in etype or "write" in etype:
            fs_mods += 1
        for pkey in ("dest_path", "path", "file_path", "src_path"):
            ext = _extract_ext_from_path(fe.get(pkey))
            if ext in SUSPICIOUS_EXTENSIONS:
                fs_suspicious_exts.add(ext)

    effective_renamed = max(files_renamed, fs_renames)
    effective_modified = max(files_modified, fs_mods)

    # Rule 1: RULE_CRYPTO_BURST
    crypto_reasons: List[str] = []
    if avg_entropy is not None and avg_entropy >= 6.5:
        detail = f"average_entropy={avg_entropy:.2f} (>= 6.5)"
        if max_entropy is not None:
            detail += f", max_entropy={max_entropy:.2f}"
        crypto_reasons.append(detail)
    if effective_renamed >= 3 and effective_modified >= 3:
        crypto_reasons.append(
            f"rapid rename/modify burst (files_renamed={effective_renamed}, files_modified={effective_modified})"
        )
    if common_ext in SUSPICIOUS_EXTENSIONS:
        crypto_reasons.append(f"suspicious most_common_extension='{common_ext}'")
    elif fs_suspicious_exts:
        crypto_reasons.append(
            f"suspicious file extension(s) observed: {', '.join(sorted(fs_suspicious_exts))}"
        )

    if crypto_reasons:
        matched_rules.append({
            "rule_id": "RULE_CRYPTO_BURST",
            "name": RULE_DEFINITIONS["RULE_CRYPTO_BURST"]["name"],
            "description": "Encryption burst indicators detected: " + "; ".join(crypto_reasons) + ".",
            "evidence": crypto_reasons,
        })

    # Rule 2: RULE_DECOY_HIT
    decoy_hits = _collect_decoy_hits(signals)
    if decoy_hits:
        matched_rules.append({
            "rule_id": "RULE_DECOY_HIT",
            "name": RULE_DEFINITIONS["RULE_DECOY_HIT"]["name"],
            "description": (
                f"Layer 6b honeypot/canary tripwire triggered on {len(decoy_hits)} file(s): "
                + ", ".join(decoy_hits[:5])
                + "."
            ),
            "evidence": decoy_hits,
        })

    # Rule 3: RULE_SHADOW_TAMPER
    shadow_reasons: List[str] = []

    def _check_shadow_text(text: str, source: str) -> None:
        low = text.lower()
        if any(phrase in low for phrase in SHADOW_TAMPER_PHRASES):
            shadow_reasons.append(f"{source}: {text.strip()[:140]}")
            return
        if any(tok in low for tok in SHADOW_TAMPER_PRIMARY_TOKENS) and any(
            act in low for act in SHADOW_TAMPER_ACTION_TOKENS
        ):
            shadow_reasons.append(f"{source}: {text.strip()[:140]}")

    for proc in signals["processes"]:
        cmd = _stringify_cmdline(proc.get("cmdline") or proc.get("command_line"))
        if cmd:
            _check_shadow_text(cmd, f"process(pid={proc.get('pid')})")

    for se in signals["sysmon_events"]:
        if se.get("shadow_tamper") or se.get("vss_tampering") or se.get("backup_tampering"):
            shadow_reasons.append(f"sysmon flag: {se.get('description') or se.get('event_type') or 'shadow_tamper'}")
        cmd = _stringify_cmdline(se.get("cmdline") or se.get("command_line") or se.get("message") or se.get("details"))
        if cmd:
            _check_shadow_text(cmd, "sysmon")

    for we in signals["win_events"]:
        msg = str(we.get("message") or we.get("command_line") or we.get("description") or "")
        if msg:
            _check_shadow_text(msg, f"windows_event(id={we.get('event_id')})")

    l6a = signals["layer6a"]
    if isinstance(l6a, dict):
        if l6a.get("shadow_copy_deleted") or l6a.get("vss_tampering") or l6a.get("backup_tampering"):
            shadow_reasons.append("layer6a: shadow-copy/backup tampering flag set")
        for key in ("command", "cmdline", "details", "alert"):
            if l6a.get(key):
                _check_shadow_text(str(l6a[key]), "layer6a")

    if signals["trigger"]:
        trig_cmd = _stringify_cmdline(signals["trigger"].get("cmdline") or signals["trigger"].get("command_line"))
        if trig_cmd:
            _check_shadow_text(trig_cmd, "trigger_event")

    shadow_reasons = list(dict.fromkeys(shadow_reasons))
    if shadow_reasons:
        matched_rules.append({
            "rule_id": "RULE_SHADOW_TAMPER",
            "name": RULE_DEFINITIONS["RULE_SHADOW_TAMPER"]["name"],
            "description": "Shadow copy / backup recovery tampering detected: " + "; ".join(shadow_reasons[:3]) + ".",
            "evidence": shadow_reasons,
        })

    # Rule 4: RULE_PERSISTENCE_LOCK
    persistence_reasons: List[str] = []

    def _inspect_persistence_record(rec: Dict[str, Any], source: str) -> None:
        event_id = _safe_int(rec.get("event_id") or rec.get("EventID"), 0)
        etype = str(rec.get("event_type") or rec.get("type") or rec.get("action") or "").lower()
        target = str(
            rec.get("target_object")
            or rec.get("registry_key")
            or rec.get("key")
            or rec.get("path")
            or rec.get("startup_path")
            or ""
        )
        cmd = _stringify_cmdline(rec.get("cmdline") or rec.get("command_line") or rec.get("message"))
        combined = f"{target} {cmd}".lower()

        is_reg_event = (
            event_id in SYSMON_REGISTRY_EVENT_IDS
            or etype in PERSISTENCE_EVENT_TYPES
            or bool(rec.get("registry_modified"))
            or bool(rec.get("startup_modified"))
            or bool(rec.get("persistence_detected"))
        )
        hits_persistence_key = any(tok in combined for tok in PERSISTENCE_KEY_TOKENS)

        if is_reg_event and (hits_persistence_key or target or etype in PERSISTENCE_EVENT_TYPES):
            detail = target or cmd or etype or f"event_id={event_id}"
            persistence_reasons.append(f"{source}: {detail[:140]}")
        elif hits_persistence_key and ("reg add" in combined or "set-itemproperty" in combined or "schtasks" in combined):
            persistence_reasons.append(f"{source}: {cmd[:140]}")

    for se in signals["sysmon_events"]:
        _inspect_persistence_record(se, "sysmon")
    for we in signals["win_events"]:
        _inspect_persistence_record(we, "windows_event")
    for proc in signals["processes"]:
        _inspect_persistence_record(proc, f"process(pid={proc.get('pid')})")
    if isinstance(l6a, dict):
        _inspect_persistence_record(l6a, "layer6a")

    persistence_reasons = list(dict.fromkeys(persistence_reasons))
    is_low_entropy = (
        (avg_entropy is not None and avg_entropy < 5.0)
        or (avg_entropy is None and effective_modified == 0 and effective_renamed == 0)
    )

    if persistence_reasons and is_low_entropy:
        ent_label = f"{avg_entropy:.2f}" if avg_entropy is not None else "0.00 (no file encryption)"
        matched_rules.append({
            "rule_id": "RULE_PERSISTENCE_LOCK",
            "name": RULE_DEFINITIONS["RULE_PERSISTENCE_LOCK"]["name"],
            "description": (
                f"Registry/startup persistence modification under low file entropy ({ent_label} < 5.0): "
                + "; ".join(persistence_reasons[:3])
                + "."
            ),
            "evidence": persistence_reasons,
        })

    # Rule 5: RULE_OUTBOUND_EXFIL
    exfil_reasons: List[str] = []

    for ne in signals["network_events"]:
        if not isinstance(ne, dict):
            continue
        etype = str(ne.get("event_type") or ne.get("type") or ne.get("alert") or "").lower()
        raddr = ne.get("remote_address") or ne.get("raddr") or ne.get("dst_ip") or ne.get("endpoint")

        if (
            ne.get("outbound_spike")
            or ne.get("anomalous_outbound")
            or ne.get("exfiltration_detected")
            or ne.get("c2_detected")
            or ne.get("is_anomalous")
            or etype in OUTBOUND_ANOMALY_TYPES
        ):
            exfil_reasons.append(
                f"anomalous outbound event ({etype or 'spike'}"
                + (f", endpoint={raddr}" if raddr else "")
                + ")"
            )
            continue

        if ne.get("new_external_endpoint") or ne.get("new_external_endpoints"):
            endpoints = ne.get("new_external_endpoints") or [ne.get("new_external_endpoint")]
            ep_str = ", ".join(str(x) for x in endpoints[:4]) if isinstance(endpoints, list) else str(endpoints)
            exfil_reasons.append(f"new external endpoint(s): {ep_str}")

        bytes_out = _safe_float(ne.get("bytes_sent") or ne.get("outbound_bytes"))
        outbound_mb = _safe_float(ne.get("outbound_mb"))
        spike_ratio = _safe_float(ne.get("spike_ratio") or ne.get("outbound_ratio"))

        if (bytes_out is not None and bytes_out >= 10_000_000) or (outbound_mb is not None and outbound_mb >= 10.0):
            mb_val = outbound_mb if outbound_mb is not None else (bytes_out / 1_000_000.0)
            exfil_reasons.append(f"high outbound transfer volume ({mb_val:.2f} MB)")
        elif spike_ratio is not None and spike_ratio >= 3.0:
            exfil_reasons.append(f"outbound traffic spike ({spike_ratio:.1f}x baseline)")

        if raddr and _is_external_address(raddr) and (ne.get("is_new") or ne.get("direction") == "outbound"):
            exfil_reasons.append(f"external outbound endpoint: {raddr}")

    external_raddrs = sorted({
        str(c.get("raddr") or c.get("remote_address"))
        for c in signals["connections"]
        if isinstance(c, dict) and _is_external_address(c.get("raddr") or c.get("remote_address"))
    })
    ext_corr_count = _safe_int(signals["correlations"].get("external_connections_count"), 0)
    if external_raddrs:
        exfil_reasons.append(f"external connection(s): {', '.join(external_raddrs[:4])}")
    elif ext_corr_count > 0:
        exfil_reasons.append(f"correlated external_connections_count={ext_corr_count}")

    exfil_reasons = list(dict.fromkeys(exfil_reasons))
    if exfil_reasons:
        matched_rules.append({
            "rule_id": "RULE_OUTBOUND_EXFIL",
            "name": RULE_DEFINITIONS["RULE_OUTBOUND_EXFIL"]["name"],
            "description": "Anomalous outbound network / C2 indicators detected: " + "; ".join(exfil_reasons[:3]) + ".",
            "evidence": exfil_reasons,
        })

    return matched_rules


def _map_rules_to_mitre(matched_rules: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    seen: Set[str] = set()
    techniques: List[Dict[str, str]] = []
    for rule in matched_rules:
        rule_def = RULE_DEFINITIONS.get(rule["rule_id"])
        if not rule_def:
            continue
        for tech in rule_def["mitre"]:
            if tech["id"] not in seen:
                seen.add(tech["id"])
                techniques.append({"id": tech["id"], "name": tech["name"]})
    return techniques


# ---------------------------------------------------------------------------
# Context Builder
# ---------------------------------------------------------------------------

def build_investigation_context(evidence_bundle: Dict[str, Any]) -> Dict[str, Any]:
    ev = evidence_bundle or {}
    signals = _extract_normalized_signals(ev)
    correlations = signals["correlations"]
    proc_section = signals["proc_sec"]
    processes = signals["processes"]
    children_by_ppid: Dict[Any, List[int]] = (
        proc_section.get("children_by_ppid")
        or proc_section.get("children_by_pid")
        or {}
    )
    connections = signals["connections"]
    trigger = signals["trigger"]

    flagged_pids: Set[int] = set(int(p) for p in (correlations.get("correlated_pids") or []) if p is not None)
    for sp in correlations.get("suspicious_processes") or []:
        if sp.get("pid") is not None:
            flagged_pids.add(int(sp["pid"]))
    if trigger.get("pid") is not None:
        flagged_pids.add(int(trigger["pid"]))

    by_pid: Dict[int, Dict[str, Any]] = {}
    for p in processes:
        pid = p.get("pid")
        if pid is None:
            continue
        by_pid[int(pid)] = p
        cmd_str = _stringify_cmdline(p.get("cmdline") or p.get("command_line")).lower()
        if any(tok in cmd_str for tok in SUSPICIOUS_CMD_TOKENS):
            flagged_pids.add(int(pid))

    retained_pids: Set[int] = set(flagged_pids)
    for pid in list(flagged_pids):
        proc = by_pid.get(pid)
        if proc and proc.get("ppid") is not None:
            retained_pids.add(int(proc["ppid"]))
        for child_pid in children_by_ppid.get(pid, children_by_ppid.get(str(pid), [])) or []:
            retained_pids.add(int(child_pid))

    retained_processes = [
        p for p in processes
        if (p.get("pid") is not None and int(p["pid"]) in retained_pids) or not flagged_pids
    ][:30]

    retained_connections = [
        c for c in connections
        if (c.get("pid") is not None and int(c["pid"]) in retained_pids)
        or _is_external_address(c.get("raddr") or c.get("remote_address"))
    ]

    all_events = signals["win_events"]
    high_signal_events = [
        e for e in all_events if str(e.get("severity", "")).lower() in ("high", "medium")
    ] or all_events[:15]

    return {
        "endpoint": ev.get("endpoint") or {},
        "features": signals["features"],
        "prediction": signals["pred_label"],
        "ransomware_probability": signals["pred_prob"],
        "trigger_event": trigger,
        "correlations": correlations,
        "filesystem_event_count": signals["fs_count"],
        "filesystem_events": signals["fs_events"][:25],
        "retained_processes": retained_processes,
        "sysmon_events": signals["sysmon_events"][:25],
        "children_by_ppid": {
            str(k): v for k, v in children_by_ppid.items() if str(k).isdigit() and int(k) in retained_pids
        } if children_by_ppid else {},
        "retained_connections": retained_connections,
        "network_events": signals["network_events"][:25],
        "layer6a": signals["layer6a"],
        "layer6b": signals["layer6b"],
        "pre_existing_scan": signals["pre_existing_scan"],
        "high_signal_event_logs": high_signal_events,
    }


# ---------------------------------------------------------------------------
# Step 4 — Deterministic Rulebook Evaluator
# ---------------------------------------------------------------------------

def _build_root_cause_summary(
    verdict: str,
    ransomware_type: str,
    matched_rules: List[Dict[str, Any]],
    mitre_techniques: List[Dict[str, str]],
    missing_evidence: List[Dict[str, str]],
    confidence_cap: float,
) -> str:
    if verdict == "insufficient_evidence":
        missing_fields = ", ".join(m["field"] for m in missing_evidence) or "all telemetry"
        return (
            f"Insufficient telemetry evidence to establish an incident verdict "
            f"(missing or empty: {missing_fields})."
        )

    parts: List[str] = []
    if matched_rules:
        rule_blurbs = [f"{r['name']} [{r['rule_id']}]: {r['description']}" for r in matched_rules]
        parts.append(
            f"Verdict '{verdict}' (type: {ransomware_type}) supported by "
            f"{len(matched_rules)} deterministic rule(s). " + " ".join(rule_blurbs)
        )
    else:
        parts.append(
            f"Verdict '{verdict}' (type: {ransomware_type}). "
            "No ransomware correlation rules triggered across available telemetry."
        )

    if mitre_techniques:
        mitre_ids = ", ".join(f"{t['id']} ({t['name']})" for t in mitre_techniques)
        parts.append(f"Mapped MITRE ATT&CK techniques: {mitre_ids}.")

    if missing_evidence:
        missing_names = ", ".join(m["field"] for m in missing_evidence)
        parts.append(
            f"Confidence capped at {confidence_cap:.2f} due to incomplete evidence ({missing_names})."
        )

    return " ".join(parts)


def _extract_iocs(context: Dict[str, Any]) -> Dict[str, List[Any]]:
    procs = context.get("retained_processes") or []
    conns = context.get("retained_connections") or []
    net_events = context.get("network_events") or []

    remote_addrs: Set[str] = set()
    for c in conns:
        addr = c.get("raddr") or c.get("remote_address")
        if addr:
            remote_addrs.add(str(addr))
    for ne in net_events:
        if isinstance(ne, dict):
            addr = ne.get("remote_address") or ne.get("raddr") or ne.get("dst_ip") or ne.get("endpoint")
            if addr:
                remote_addrs.add(str(addr))

    return {
        "pids": sorted({int(p["pid"]) for p in procs if p.get("pid") is not None}),
        "exe_paths": sorted({str(p["exe"]) for p in procs if p.get("exe")}),
        "cmdlines": sorted({
            _stringify_cmdline(p.get("cmdline") or p.get("command_line"))
            for p in procs
            if p.get("cmdline") or p.get("command_line")
        }),
        "remote_addresses": sorted(remote_addrs),
    }


def _run_rulebook_v1(
    evidence_bundle: Dict[str, Any],
    context: Dict[str, Any],
    coverage: Dict[str, Any],
    triage: Dict[str, Any],
) -> Dict[str, Any]:
    ransomware_type = str(triage.get("ransomware_type") or "INSUFFICIENT_EVIDENCE")
    missing_evidence = coverage["missing_evidence"]
    confidence_cap = float(coverage["confidence_cap"])

    if coverage["is_empty"]:
        summary = _build_root_cause_summary(
            verdict="insufficient_evidence",
            ransomware_type=ransomware_type,
            matched_rules=[],
            mitre_techniques=[],
            missing_evidence=missing_evidence,
            confidence_cap=0.0,
        )
        return {
            "stage": "incident_investigation",
            "investigated_at": datetime.now(timezone.utc).isoformat(),
            "analysis_source": "heuristic_fallback",
            "rulebook_version": "rulebook_v1",
            "verdict": "insufficient_evidence",
            "canonical_verdict": "insufficient_evidence",
            "confidence_score": 0.0,
            "confidence_cap": 0.0,
            "severity": "low",
            "ransomware_type": ransomware_type,
            "triage_confidence": triage.get("confidence", 0.0),
            "matched_indicators": triage.get("matched_indicators") or [],
            "matched_rules": [],
            "mitre_techniques": [],
            "root_cause_summary": summary,
            "attack_chain_summary": summary,
            "indicators_of_compromise": {
                "pids": [],
                "exe_paths": [],
                "cmdlines": [],
                "remote_addresses": [],
            },
            "recommended_containment": [
                "Collect complete telemetry (filesystem, processes, network, windows_event_logs) before containment."
            ],
            "confirmed_facts": [],
            "ai_hypotheses": [],
            "missing_evidence": missing_evidence,
        }

    signals = _extract_normalized_signals(evidence_bundle)
    matched_rules = _evaluate_correlation_rules(signals)
    mitre_techniques = _map_rules_to_mitre(matched_rules)

    threat_score = sum(RULE_DEFINITIONS[r["rule_id"]]["weight"] for r in matched_rules)

    pred_prob = signals["pred_prob"]
    pred_label = signals["pred_label"]
    if pred_prob is not None:
        if pred_prob >= 0.80:
            threat_score += 0.25
        elif pred_prob >= 0.50:
            threat_score += 0.15
    elif pred_label in ("ransomware", "malicious", "1", "true"):
        threat_score += 0.20

    destructive_ratio = _safe_float(signals["features"].get("destructive_activity_ratio"))
    if destructive_ratio is not None and destructive_ratio >= 0.5:
        threat_score += 0.10

    threat_score = min(1.0, round(threat_score, 4))
    rule_ids = {r["rule_id"] for r in matched_rules}

    if (
        threat_score >= 0.70
        or len(matched_rules) >= 2
        or ("RULE_DECOY_HIT" in rule_ids and threat_score >= 0.55)
        or ("RULE_SHADOW_TAMPER" in rule_ids and "RULE_OUTBOUND_EXFIL" in rule_ids)
    ):
        verdict = "confirmed_ransomware"
        severity = "critical" if (len(matched_rules) >= 2 or "RULE_DECOY_HIT" in rule_ids) else "high"
        raw_confidence = max(0.75, threat_score)
    elif len(matched_rules) == 1 or threat_score >= 0.30:
        verdict = "suspicious_activity"
        severity = "high" if threat_score >= 0.50 else "medium"
        raw_confidence = max(0.50, threat_score)
    else:
        verdict = "false_positive"
        severity = "low"
        raw_confidence = max(0.55, 1.0 - threat_score - (pred_prob or 0.0) * 0.25)

    confidence_score = round(max(0.0, min(1.0, raw_confidence, confidence_cap)), 2)

    summary = _build_root_cause_summary(
        verdict=verdict,
        ransomware_type=ransomware_type,
        matched_rules=matched_rules,
        mitre_techniques=mitre_techniques,
        missing_evidence=missing_evidence,
        confidence_cap=confidence_cap,
    )

    confirmed_facts = [r["description"] for r in matched_rules]
    if pred_prob is not None:
        confirmed_facts.append(f"ML classifier ransomware_probability={pred_prob:.2f} (label={pred_label or 'n/a'}).")

    if verdict == "confirmed_ransomware":
        containment = [
            "Isolate affected endpoint from the network immediately.",
            "Suspend or terminate correlated malicious PID(s) and child processes.",
            "Block identified external C2/exfiltration endpoints at the firewall.",
            "Preserve volatile memory and forensic evidence_bundle for DFIR recovery.",
        ]
    elif verdict == "suspicious_activity":
        containment = [
            "Escalate to SOC analyst for immediate triage and process tree review.",
            "Temporarily restrict outbound network access for flagged PID(s).",
            "Verify backup/VSS integrity and inspect honeypot decoy status.",
        ]
    else:
        containment = ["Continue passive monitoring; no containment required."]

    return {
        "stage": "incident_investigation",
        "investigated_at": datetime.now(timezone.utc).isoformat(),
        "analysis_source": "heuristic_fallback",
        "rulebook_version": "rulebook_v1",
        "verdict": verdict,
        "canonical_verdict": TO_CANONICAL_VERDICT[verdict],
        "confidence_score": confidence_score,
        "confidence_cap": confidence_cap,
        "severity": severity,
        "ransomware_type": ransomware_type,
        "triage_confidence": triage.get("confidence", 0.0),
        "matched_indicators": triage.get("matched_indicators") or [],
        "matched_rules": matched_rules,
        "mitre_techniques": mitre_techniques,
        "root_cause_summary": summary,
        "attack_chain_summary": summary,
        "indicators_of_compromise": _extract_iocs(context),
        "recommended_containment": containment,
        "confirmed_facts": confirmed_facts,
        "ai_hypotheses": [],
        "missing_evidence": missing_evidence,
    }


# ---------------------------------------------------------------------------
# Optional LLM Enrichment (Local Ollama / OpenAI / Gemini)
# ---------------------------------------------------------------------------

def _call_ollama(payload: Dict[str, Any]) -> Dict[str, Any]:
    model = os.getenv("OLLAMA_MODEL")
    if not model:
        raise RuntimeError("OLLAMA_MODEL not configured")
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    body = json.dumps({
        "model": model,
        "format": "json",
        "stream": False,
        "options": {"temperature": 0.1},
        "messages": [
            {"role": "system", "content": DFIR_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(payload)},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/chat",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    return json.loads(raw["message"]["content"])


def _call_openai(payload: Dict[str, Any]) -> Dict[str, Any]:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY not configured")
    body = json.dumps({
        "model": os.getenv("ARGUS_LLM_MODEL", "gpt-4o-mini"),
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": DFIR_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(payload)},
        ],
        "temperature": 0.1,
    }).encode("utf-8")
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
    return json.loads(raw["choices"][0]["message"]["content"])


# Backward-compatible symbol expected by unit tests
_default_openai_call = _call_openai


def _call_gemini(payload: Dict[str, Any]) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY not configured")
    model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent?key={api_key}"
    )
    body = json.dumps({
        "system_instruction": {"parts": [{"text": DFIR_SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": json.dumps(payload)}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    text = raw["candidates"][0]["content"]["parts"][0]["text"]
    return json.loads(text)


def _call_llm_with_fallback(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Try OpenAI first (main); fall back to Gemini if OpenAI is unset or fails."""
    if os.getenv("OPENAI_API_KEY"):
        try:
            return _default_openai_call(payload)
        except Exception as err:
            logger.warning("Primary OpenAI LLM failed (%s); trying Gemini fallback.", err)
            if os.getenv("GEMINI_API_KEY"):
                return _call_gemini(payload)
            raise
    if os.getenv("GEMINI_API_KEY"):
        return _call_gemini(payload)
    raise RuntimeError("No LLM provider configured")


def _resolve_optional_llm_caller(
    llm_client: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Optional[Callable[[Dict[str, Any]], Dict[str, Any]]]:
    if llm_client is not None:
        return llm_client
    try:
        from backend.egress_guard import is_offline_mode
    except ImportError:
        from egress_guard import is_offline_mode
    if is_offline_mode():
        return None
    if os.getenv("OLLAMA_MODEL"):
        return _call_ollama
    if os.getenv("OPENAI_API_KEY") or os.getenv("GEMINI_API_KEY"):
        return _call_llm_with_fallback
    return None


def _run_triage(evidence_bundle: Dict[str, Any]) -> Dict[str, Any]:
    try:
        from backend.triage_engine import classify_ransomware_type
    except ImportError:
        try:
            from triage_engine import classify_ransomware_type
        except ImportError:
            return {"ransomware_type": "INSUFFICIENT_EVIDENCE", "confidence": 0.0, "matched_indicators": []}

    try:
        res = classify_ransomware_type(evidence_bundle=evidence_bundle)
        if isinstance(res, dict):
            return res
    except Exception as err:
        logger.warning("triage_engine classification failed (%s); defaulting to INSUFFICIENT_EVIDENCE.", err)
    return {"ransomware_type": "INSUFFICIENT_EVIDENCE", "confidence": 0.0, "matched_indicators": []}


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------

def investigate_incident(
    evidence_bundle: Dict[str, Any],
    llm_client: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Investigate a forensic evidence_bundle deterministically using rulebook_v1.
    If an optional local Ollama, OpenAI, Gemini key, or custom llm_client is active
    (and evidence is not empty), enriches the narrative and verdict while strictly
    enforcing confidence_cap, backward-compatible verdicts, and deterministic rule/MITRE facts.
    """
    bundle = evidence_bundle or {}
    coverage = _assess_evidence_coverage(bundle)
    context = build_investigation_context(bundle)
    triage = _run_triage(bundle)

    baseline = _run_rulebook_v1(bundle, context, coverage, triage)

    if coverage["is_empty"]:
        return baseline

    caller = _resolve_optional_llm_caller(llm_client)
    if caller is None:
        return baseline

    llm_input = {
        **context,
        "rulebook_v1_baseline": {
            "verdict": baseline["verdict"],
            "canonical_verdict": baseline["canonical_verdict"],
            "confidence_score": baseline["confidence_score"],
            "confidence_cap": baseline["confidence_cap"],
            "ransomware_type": baseline["ransomware_type"],
            "matched_rules": baseline["matched_rules"],
            "mitre_techniques": baseline["mitre_techniques"],
            "missing_evidence": baseline["missing_evidence"],
        },
    }

    try:
        parsed = caller(llm_input)
        if not isinstance(parsed, dict):
            raise ValueError("LLM response must be a JSON object")

        raw_verdict = str(parsed.get("verdict", baseline["verdict"])).strip().lower()
        verdict = TO_LEGACY_VERDICT.get(raw_verdict, baseline["verdict"])
        if verdict not in VALID_VERDICTS:
            verdict = baseline["verdict"]

        severity = str(parsed.get("severity", baseline["severity"])).strip().lower()
        if severity not in VALID_SEVERITIES:
            severity = baseline["severity"]

        llm_conf = _safe_float(parsed.get("confidence_score"), baseline["confidence_score"])
        assert llm_conf is not None
        confidence_score = round(
            max(0.0, min(1.0, llm_conf, float(coverage["confidence_cap"]))), 2
        )

        merged_mitre = list(baseline["mitre_techniques"])
        seen_mitre = {t["id"] for t in merged_mitre}
        for t in parsed.get("mitre_techniques") or []:
            if isinstance(t, dict) and t.get("id") and t["id"] not in seen_mitre:
                seen_mitre.add(str(t["id"]))
                merged_mitre.append({"id": str(t["id"]), "name": str(t.get("name", ""))})

        summary = str(
            parsed.get("attack_chain_summary")
            or parsed.get("root_cause_summary")
            or baseline["root_cause_summary"]
        )

        return {
            **baseline,
            "analysis_source": "llm",
            "verdict": verdict,
            "canonical_verdict": TO_CANONICAL_VERDICT.get(verdict, baseline["canonical_verdict"]),
            "confidence_score": confidence_score,
            "severity": severity,
            "mitre_techniques": merged_mitre,
            "root_cause_summary": summary,
            "attack_chain_summary": summary,
            "indicators_of_compromise": (
                parsed.get("indicators_of_compromise")
                if isinstance(parsed.get("indicators_of_compromise"), dict)
                else baseline["indicators_of_compromise"]
            ),
            "recommended_containment": (
                parsed.get("recommended_containment")
                if isinstance(parsed.get("recommended_containment"), list) and parsed.get("recommended_containment")
                else baseline["recommended_containment"]
            ),
            "confirmed_facts": (
                parsed.get("confirmed_facts")
                if isinstance(parsed.get("confirmed_facts"), list) and parsed.get("confirmed_facts")
                else baseline["confirmed_facts"]
            ),
            "ai_hypotheses": (
                parsed.get("ai_hypotheses")
                if isinstance(parsed.get("ai_hypotheses"), list)
                else []
            ),
        }
    except Exception as err:
        logger.warning("Optional LLM investigation unavailable (%s); returning rulebook_v1 result.", err)
        return baseline
