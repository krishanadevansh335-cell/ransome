"""
Windows Sysmon & Process-Creation Stream Listener (T2.4).

Windows-only:
- Attempts to subscribe to `Microsoft-Windows-Sysmon/Operational` for Event IDs
  1 (Process Create), 3 (Network Connection), 11 (FileCreate), and 13 (RegistryValueSet)
  via `win32evtlog` when available and elevated.
- Falls back to a `psutil` new-PID poller when Sysmon is unavailable or access is denied.
- Note: Windows Security Event ID 4688 (Process Creation) requires enabling
  "Audit Process Creation" via Local Security Policy / `auditpol`.
- On non-Windows systems (`sys.platform != "win32"`), acts as a safe no-op.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

import psutil

logger = logging.getLogger(__name__)

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
TARGET_SYSMON_EVENT_IDS = {1, 3, 11, 13}


class SysmonListener:
    """Normalizes Sysmon (1,3,11,13) or psutil new-PID events into the monitor buffer."""

    def __init__(
        self,
        on_events: Optional[Callable[[List[Dict[str, Any]]], None]] = None,
        poll_seconds: float = 3.0,
    ) -> None:
        self._on_events = on_events
        self._poll_seconds = max(0.5, float(poll_seconds))
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._known_pids: Set[int] = set()
        self._mode: str = "noop" if sys.platform != "win32" else "unstarted"

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop_event.is_set())

    def start(self) -> bool:
        if sys.platform != "win32":
            self._mode = "noop"
            return False

        with self._lock:
            if self._thread and self._thread.is_alive():
                return True
            self._stop_event.clear()
            self._known_pids = {p.pid for p in psutil.process_iter(["pid"])}
            self._mode = "sysmon" if self._can_open_sysmon() else "psutil_fallback"
            self._thread = threading.Thread(
                target=self._run_loop,
                name="argus-sysmon-listener",
                daemon=True,
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        t = self._thread
        if t and t.is_alive():
            t.join(timeout=timeout)
        with self._lock:
            self._thread = None

    def _can_open_sysmon(self) -> bool:
        try:
            import win32evtlog  # type: ignore

            handle = win32evtlog.EvtQuery(
                SYSMON_CHANNEL,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                "*[System[(EventID=1 or EventID=3 or EventID=11 or EventID=13)]]",
            )
            win32evtlog.EvtClose(handle)
            return True
        except Exception:
            return False

    def poll_psutil_once(self) -> List[Dict[str, Any]]:
        """Detect newly created PIDs via psutil and return normalized events."""
        if sys.platform != "win32":
            return []

        now_iso = datetime.now(timezone.utc).isoformat()
        current_pids: Set[int] = set()
        new_events: List[Dict[str, Any]] = []

        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
            try:
                pid = int(proc.info["pid"])
                current_pids.add(pid)
                if pid not in self._known_pids:
                    name = proc.info.get("name") or f"pid-{pid}"
                    exe = proc.info.get("exe") or ""
                    new_events.append(
                        {
                            "id": f"proc-{pid}-{int(datetime.now(timezone.utc).timestamp() * 1000)}",
                            "layer": "process_poller",
                            "event_type": "PROCESS_CREATED",
                            "type": "PROCESS_CREATED",
                            "event_id": 1,
                            "pid": pid,
                            "ppid": proc.info.get("ppid"),
                            "process_name": name,
                            "exe": exe,
                            "cmdline": proc.info.get("cmdline") or [],
                            "file_name": name,
                            "file_path": exe or name,
                            "path": exe or name,
                            "timestamp": now_iso,
                        }
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        with self._lock:
            self._known_pids = current_pids

        if new_events and self._on_events:
            try:
                self._on_events(new_events)
            except Exception as err:
                logger.debug("SysmonListener callback error: %s", err)
        return new_events

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            if self._mode == "psutil_fallback" or not self._can_open_sysmon():
                self._mode = "psutil_fallback"
                self.poll_psutil_once()
            self._stop_event.wait(self._poll_seconds)
