"""
Stage 2: Additional Evidence Collection Service for ARGUS.

Collects and correlates:
- Endpoint metadata (hostname, platform, architecture, user, UTC timestamp)
- Process activity & parent-child lineage (psutil + children_by_pid map)
- Network connections & owning PIDs (psutil.net_connections)
- Windows Event Logs (wevtutil with XPath time-window filter & safe fallback)
- Filesystem activity & cross-source PID/path correlation
"""

from __future__ import annotations

import getpass
import hashlib
import json
import logging
import platform
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import psutil

logger = logging.getLogger(__name__)

# High-signal Windows Event ID mappings (Security, System, Sysmon)
EVENT_ID_MAP: Dict[int, Dict[str, str]] = {
    4624: {"name": "Successful Logon", "severity": "info"},
    4625: {"name": "Failed Logon", "severity": "medium"},
    4688: {"name": "Process Creation", "severity": "info"},
    4689: {"name": "Process Termination", "severity": "info"},
    4720: {"name": "User Account Created", "severity": "medium"},
    4728: {"name": "Member Added to Security-Enabled Global Group", "severity": "high"},
    7045: {"name": "New Service Installed", "severity": "high"},
    1: {"name": "Sysmon Process Create", "severity": "info"},
    3: {"name": "Sysmon Network Connection", "severity": "info"},
    11: {"name": "Sysmon FileCreate", "severity": "info"},
    13: {"name": "Sysmon RegistryEvent", "severity": "medium"},
}

SUSPICIOUS_PATH_MARKERS = ("\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\", "/tmp/")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceCollector:
    """Collects multi-source endpoint evidence for Stage 3 investigation."""

    def collect_endpoint_metadata(self) -> Dict[str, Any]:
        """Collect endpoint metadata."""
        return {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "user": getpass.getuser(),
            "collected_at": _utc_now_iso(),
        }

    collect_endpoint_info = collect_endpoint_metadata

    def collect_processes(self, limit: int = 100) -> Dict[str, Any]:
        """
        Collect active processes and build a parent-child lookup map (children_by_pid).
        """
        processes: List[Dict[str, Any]] = []
        children_by_pid: Dict[int, List[int]] = {}

        attrs = ["pid", "ppid", "name", "exe", "cmdline", "create_time", "username"]
        for proc in psutil.process_iter(attrs):
            if len(processes) >= limit:
                break
            try:
                info = proc.info
                pid = info.get("pid")
                ppid = info.get("ppid")
                create_ts = info.get("create_time")
                created_iso = (
                    datetime.fromtimestamp(create_ts, tz=timezone.utc).isoformat()
                    if create_ts
                    else None
                )
                processes.append(
                    {
                        "pid": pid,
                        "ppid": ppid,
                        "name": info.get("name") or "unknown",
                        "exe": info.get("exe"),
                        "cmdline": info.get("cmdline") or [],
                        "username": info.get("username"),
                        "created_at": created_iso,
                    }
                )
                if ppid is not None and pid is not None and ppid != pid:
                    children_by_pid.setdefault(ppid, []).append(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as err:
                logger.debug("Process inspection skipped: %s", err)

        return {
            "count": len(processes),
            "processes": processes,
            "children_by_ppid": children_by_pid,
            "children_by_pid": children_by_pid,
        }

    def collect_network_connections(self, limit: int = 100) -> Dict[str, Any]:
        """Collect active TCP/UDP network connections and owning PIDs."""
        connections: List[Dict[str, Any]] = []
        try:
            raw_conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError) as err:
            logger.warning("Network connection enumeration denied: %s", err)
            return {"count": 0, "connections": [], "status": "partial_unprivileged"}
        except Exception as err:
            logger.warning("Network connection enumeration failed: %s", err)
            return {"count": 0, "connections": [], "status": "unavailable", "error": str(err)}

        for conn in raw_conns[:limit]:
            laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None
            raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None
            sock_type = "TCP" if conn.type == socket.SOCK_STREAM else "UDP" if conn.type == socket.SOCK_DGRAM else str(conn.type)
            connections.append(
                {
                    "pid": conn.pid,
                    "type": sock_type,
                    "laddr": laddr,
                    "raddr": raddr,
                    "status": conn.status,
                }
            )

        return {
            "count": len(connections),
            "connections": connections,
            "status": "ok",
        }

    def collect_windows_event_logs(
        self,
        channels: Optional[List[str]] = None,
        lookback_minutes: int = 15,
        max_events: int = 50,
    ) -> Dict[str, Any]:
        """
        Query recent Windows Event Logs using wevtutil with an XPath time-window filter.
        Returns empty list + status ('partial_unprivileged' or 'unavailable') on failure.
        """
        if sys.platform != "win32":
            return {
                "supported": False,
                "status": "unavailable",
                "count": 0,
                "events": [],
                "reason": "Windows Event Logs are only available on Windows.",
            }

        target_channels = channels or [
            "Security",
            "System",
            "Application",
            "Microsoft-Windows-Sysmon/Operational",
        ]
        ms_window = max(1, lookback_minutes) * 60 * 1000
        xpath_query = f"*[System[TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"

        events: List[Dict[str, Any]] = []
        errors: Dict[str, str] = {}

        for channel in target_channels:
            try:
                cmd = [
                    "wevtutil",
                    "qe",
                    channel,
                    f"/q:{xpath_query}",
                    f"/c:{max_events}",
                    "/rd:true",
                    "/f:xml",
                ]
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode != 0:
                    errors[channel] = (proc.stderr or f"exit_code_{proc.returncode}").strip()
                    continue

                root = ET.fromstring(f"<Events>{proc.stdout}</Events>")
                for ev in root.findall(".//Event"):
                    sys_node = ev.find("System")
                    if sys_node is None:
                        continue
                    provider = sys_node.find("Provider")
                    event_id = sys_node.find("EventID")
                    level = sys_node.find("Level")
                    time_created = sys_node.find("TimeCreated")
                    event_id_val = int(event_id.text) if event_id is not None and event_id.text else None
                    mapped = EVENT_ID_MAP.get(event_id_val, {}) if event_id_val is not None else {}
                    events.append(
                        {
                            "channel": channel,
                            "provider": provider.attrib.get("Name") if provider is not None else None,
                            "event_id": event_id_val,
                            "event_name": mapped.get("name", "Unknown Event"),
                            "severity": mapped.get("severity", "info"),
                            "level": int(level.text) if level is not None and level.text else None,
                            "timestamp": time_created.attrib.get("SystemTime") if time_created is not None else None,
                        }
                    )
            except (subprocess.SubprocessError, PermissionError) as err:
                errors[channel] = str(err)
            except Exception as err:
                errors[channel] = str(err)

        status = "ok"
        if errors and not events:
            status = "partial_unprivileged" if any("Access" in e or "denied" in e.lower() for e in errors.values()) else "unavailable"
        elif errors:
            status = "partial_unprivileged"

        return {
            "supported": True,
            "status": status,
            "count": len(events),
            "events": events,
            "errors": errors,
        }

    def collect_evidence_bundle(
        self,
        filesystem_events: Optional[List[Dict[str, Any]]] = None,
        trigger_event: Optional[Dict[str, Any]] = None,
        target_pids: Optional[List[int]] = None,
        lookback_minutes: int = 15,
        max_events: int = 50,
    ) -> Dict[str, Any]:
        """Collect and correlate a complete Stage 2 evidence bundle."""
        fs_events = filesystem_events or []
        proc_data = self.collect_processes(limit=max_events * 2)
        net_data = self.collect_network_connections(limit=max_events * 2)
        win_logs = self.collect_windows_event_logs(
            lookback_minutes=lookback_minutes,
            max_events=max_events,
        )

        # Cross-source correlation: highlight PIDs & exe paths across file events, processes, and sockets
        fs_pids = {ev.get("pid") for ev in fs_events if ev.get("pid") is not None}
        if trigger_event and trigger_event.get("pid") is not None:
            fs_pids.add(trigger_event["pid"])
        if target_pids:
            fs_pids.update(target_pids)

        active_pids = {p["pid"] for p in proc_data["processes"] if p.get("pid") is not None}
        net_pids = {c["pid"] for c in net_data["connections"] if c.get("pid") is not None}
        correlated_pids = sorted(fs_pids & (active_pids | net_pids))

        fs_paths = {ev.get("file_path") or ev.get("exe") for ev in fs_events if ev.get("file_path") or ev.get("exe")}
        correlated_exes = sorted(
            {
                p["exe"]
                for p in proc_data["processes"]
                if p.get("exe") and (p["exe"] in fs_paths or p.get("pid") in correlated_pids)
            }
        )
        suspicious_processes = [
            {"pid": p["pid"], "name": p["name"], "exe": p["exe"]}
            for p in proc_data["processes"]
            if p.get("exe") and any(m in p["exe"].lower() for m in SUSPICIOUS_PATH_MARKERS)
        ]
        external_connections = [
            c for c in net_data["connections"]
            if c.get("raddr") and not c["raddr"].startswith(("127.0.0.1:", "::1:"))
        ]

        bundle = {
            "stage": "evidence_collection",
            "collected_at": _utc_now_iso(),
            "endpoint": self.collect_endpoint_metadata(),
            "trigger_event": trigger_event,
            "filesystem": {
                "count": len(fs_events),
                "events": fs_events,
            },
            "processes": proc_data,
            "network": net_data,
            "windows_event_logs": win_logs,
            "correlations": {
                "correlated_pids": correlated_pids,
                "correlated_exes": correlated_exes,
                "suspicious_processes": suspicious_processes,
                "external_connections_count": len(external_connections),
            },
            "yara_scans": self._collect_yara_scans(fs_events),
        }
        canonical = json.dumps(bundle, sort_keys=True, default=str).encode("utf-8")
        bundle["sha256_integrity_hash"] = hashlib.sha256(canonical).hexdigest()
        return bundle

    def _collect_yara_scans(self, fs_events: List[Dict[str, Any]], max_files: int = 20) -> Dict[str, Any]:
        """Run read-only local YARA scans on unique existing files from fs_events if rules are loaded."""
        try:
            try:
                from backend.yara_engine import default_yara_scanner
            except ImportError:
                from yara_engine import default_yara_scanner
            if default_yara_scanner.rule_manager.compiled_rules is None:
                return {"performed": False, "reason": "No compiled YARA rules loaded", "matches": []}
            seen: set[str] = set()
            matches: List[Dict[str, Any]] = []
            scanned = 0
            for ev in fs_events:
                fp = str(ev.get("file_path") or ev.get("path") or "")
                if not fp or fp in seen:
                    continue
                seen.add(fp)
                res = default_yara_scanner.scan_file(fp)
                scanned += res.get("files_scanned", 0)
                matches.extend(res.get("matches", []))
                if len(seen) >= max_files:
                    break
            return {
                "performed": True,
                "files_scanned": scanned,
                "matches_count": len(matches),
                "matches": matches,
            }
        except Exception as err:
            return {"performed": False, "reason": str(err), "matches": []}

    collect_bundle = collect_evidence_bundle


evidence_collector = EvidenceCollector()
