"""T1.2 tests: continuous NetworkMonitor delta correctness, AccessDenied handling, and clean shutdown."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import psutil

from backend.network_monitor import NetworkMonitor


def _conn(pid: int, status: str, l_ip: str = "127.0.0.1", l_port: int = 5000, r_ip: str | None = None, r_port: int | None = None):
    laddr = SimpleNamespace(ip=l_ip, port=l_port)
    raddr = SimpleNamespace(ip=r_ip, port=r_port) if r_ip else None
    return SimpleNamespace(pid=pid, status=status, laddr=laddr, raddr=raddr)


def test_t1_2_delta_correctness_and_pid_counts():
    received = []
    nm = NetworkMonitor(on_events=received.extend, poll_seconds=0.5)

    poll1 = [
        _conn(100, "ESTABLISHED", r_ip="198.51.100.10", r_port=443),
        _conn(200, "LISTEN", l_ip="0.0.0.0", l_port=8080),
    ]
    with patch("backend.network_monitor.psutil.net_connections", return_value=poll1):
        d1 = nm.poll_once()
    assert len(d1) == 2
    assert {e["event_type"] for e in d1} == {"NEW_REMOTE_ENDPOINT", "NEW_LISTENING_PORT"}

    # Same connections -> zero deltas
    with patch("backend.network_monitor.psutil.net_connections", return_value=poll1):
        d2 = nm.poll_once()
    assert d2 == []

    # Add a second connection on PID 100 -> pid_connection_count == 2
    poll2 = poll1 + [_conn(100, "ESTABLISHED", r_ip="198.51.100.20", r_port=8443)]
    with patch("backend.network_monitor.psutil.net_connections", return_value=poll2):
        d3 = nm.poll_once()
    assert len(d3) == 1
    assert d3[0]["remote_address"] == "198.51.100.20:8443"
    assert d3[0]["pid_connection_count"] == 2
    assert len(received) == 3
    assert nm.get_status()["coverage"] == "full"


def test_t1_2_access_denied_reports_partial_coverage_without_crashing():
    nm = NetworkMonitor()
    with patch("backend.network_monitor.psutil.net_connections", side_effect=psutil.AccessDenied(pid=0)):
        deltas = nm.poll_once()
    assert deltas == []
    st = nm.get_status()
    assert st["coverage"] == "partial"
    assert st["access_denied"] is True


def test_t1_2_clean_thread_start_and_shutdown():
    nm = NetworkMonitor(poll_seconds=0.1)
    with patch("backend.network_monitor.psutil.net_connections", return_value=[]):
        nm.start()
        assert nm.is_running is True
        nm.stop(timeout=2.0)
        assert nm.is_running is False
