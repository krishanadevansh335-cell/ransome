"""
Continuous Network Telemetry Monitor (T1.2).

Polls `psutil.net_connections(kind="inet")` on a background thread every
`ARGUS_NET_POLL_SECONDS` (default 5s), computes connection deltas (new remote
endpoints, new listening ports, per-PID counts), and emits normalized network
events into the monitor's event buffer / network signal store.

NOTE: Per the frozen ML contract, network telemetry feeds correlation and
triage layers only; the 33-feature ML vector in `ml_model/` is intentionally
unchanged.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import psutil

logger = logging.getLogger(__name__)


def _get_poll_seconds() -> float:
    try:
        return max(0.5, float(os.getenv("ARGUS_NET_POLL_SECONDS", "5") or 5))
    except Exception:
        return 5.0


class NetworkMonitor:
    """Background INET socket delta watcher with graceful AccessDenied handling."""

    def __init__(
        self,
        on_events: Optional[Callable[[List[Dict[str, Any]]], None]] = None,
        poll_seconds: Optional[float] = None,
    ) -> None:
        self._on_events = on_events
        self._poll_seconds = poll_seconds
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._known_remotes: Set[Tuple[Optional[int], str]] = set()
        self._known_listeners: Set[Tuple[Optional[int], str]] = set()
        self._pid_counts: Dict[int, int] = {}
        self._partial_coverage: bool = False
        self._last_error: Optional[str] = None
        self._last_poll_at: Optional[str] = None
        self._recent_deltas: List[Dict[str, Any]] = []

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop_event.is_set())

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self.is_running,
                "coverage": "partial" if self._partial_coverage else "full",
                "access_denied": self._partial_coverage,
                "last_error": self._last_error,
                "last_poll_at": self._last_poll_at,
                "tracked_remote_endpoints": len(self._known_remotes),
                "tracked_listening_ports": len(self._known_listeners),
                "active_pids": len(self._pid_counts),
            }

    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="argus-network-monitor",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            self._thread = None

    def _run_loop(self) -> None:
        interval = self._poll_seconds if self._poll_seconds is not None else _get_poll_seconds()
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(interval)

    def poll_once(self) -> List[Dict[str, Any]]:
        """Execute one `psutil.net_connections(kind='inet')` poll and compute deltas."""
        now_iso = datetime.now(timezone.utc).isoformat()
        now_ts = time.time()
        try:
            conns = psutil.net_connections(kind="inet")
            partial = False
            err_msg = None
        except psutil.AccessDenied as err:
            logger.debug("NetworkMonitor AccessDenied (partial coverage): %s", err)
            with self._lock:
                self._partial_coverage = True
                self._last_error = str(err) or "AccessDenied"
                self._last_poll_at = now_iso
            return []
        except Exception as err:
            logger.warning("NetworkMonitor poll failed: %s", err)
            with self._lock:
                self._partial_coverage = True
                self._last_error = str(err)
                self._last_poll_at = now_iso
            return []

        current_remotes: Set[Tuple[Optional[int], str]] = set()
        current_listeners: Set[Tuple[Optional[int], str]] = set()
        pid_counter: Counter = Counter()

        for c in conns:
            pid = getattr(c, "pid", None)
            if pid is not None:
                pid_counter[int(pid)] += 1
            status = str(getattr(c, "status", "") or "").upper()
            raddr = getattr(c, "raddr", None)
            laddr = getattr(c, "laddr", None)

            if raddr and getattr(raddr, "ip", None):
                r_str = f"{raddr.ip}:{raddr.port}"
                current_remotes.add((pid, r_str))
            if status == "LISTEN" and laddr and getattr(laddr, "ip", None):
                l_str = f"{laddr.ip}:{laddr.port}"
                current_listeners.add((pid, l_str))

        deltas: List[Dict[str, Any]] = []
        with self._lock:
            new_remotes = current_remotes - self._known_remotes
            new_listeners = current_listeners - self._known_listeners

            for pid, r_str in sorted(new_remotes, key=lambda x: (x[0] or 0, x[1])):
                deltas.append(
                    {
                        "id": f"net-{int(now_ts * 1000)}-{len(deltas) + 1}",
                        "layer": "network",
                        "event_type": "NEW_REMOTE_ENDPOINT",
                        "type": "NEW_REMOTE_ENDPOINT",
                        "pid": pid,
                        "remote_address": r_str,
                        "pid_connection_count": pid_counter.get(pid, 1) if pid is not None else 0,
                        "file_name": f"socket:{r_str}",
                        "file_path": f"net://{r_str}",
                        "path": f"net://{r_str}",
                        "risk_score": 0.0,
                        "status": "observed",
                        "timestamp": now_iso,
                    }
                )

            for pid, l_str in sorted(new_listeners, key=lambda x: (x[0] or 0, x[1])):
                deltas.append(
                    {
                        "id": f"net-listen-{int(now_ts * 1000)}-{len(deltas) + 1}",
                        "layer": "network",
                        "event_type": "NEW_LISTENING_PORT",
                        "type": "NEW_LISTENING_PORT",
                        "pid": pid,
                        "local_address": l_str,
                        "pid_connection_count": pid_counter.get(pid, 1) if pid is not None else 0,
                        "file_name": f"listen:{l_str}",
                        "file_path": f"listen://{l_str}",
                        "path": f"listen://{l_str}",
                        "risk_score": 0.0,
                        "status": "observed",
                        "timestamp": now_iso,
                    }
                )

            self._known_remotes = current_remotes
            self._known_listeners = current_listeners
            self._pid_counts = dict(pid_counter)
            self._partial_coverage = partial
            self._last_error = err_msg
            self._last_poll_at = now_iso
            if deltas:
                self._recent_deltas = (deltas + self._recent_deltas)[:100]

        if deltas and self._on_events:
            try:
                self._on_events(deltas)
            except Exception as err:
                logger.debug("NetworkMonitor callback error: %s", err)

        return deltas
