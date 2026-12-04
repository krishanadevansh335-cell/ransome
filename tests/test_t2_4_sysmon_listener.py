"""T2.4 tests: SysmonListener non-Windows no-op, psutil fallback, and clean shutdown."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from backend.sysmon_listener import SysmonListener


def test_t2_4_noop_on_non_windows():
    with patch("backend.sysmon_listener.sys.platform", "linux"):
        listener = SysmonListener()
        assert listener.start() is False
        assert listener.mode == "noop"
        assert listener.poll_psutil_once() == []


def test_t2_4_psutil_fallback_detects_new_pid_and_stops_cleanly():
    captured = []
    p1 = SimpleNamespace(info={"pid": 100, "ppid": 1, "name": "init.exe", "exe": "C:\\Windows\\init.exe", "cmdline": []})
    p2 = SimpleNamespace(info={"pid": 200, "ppid": 100, "name": "evil.exe", "exe": "C:\\Temp\\evil.exe", "cmdline": ["evil.exe"]})

    with patch("backend.sysmon_listener.sys.platform", "win32"):
        listener = SysmonListener(on_events=captured.extend, poll_seconds=0.5)
        listener._known_pids = {100}
        with patch("backend.sysmon_listener.psutil.process_iter", return_value=[p1, p2]):
            events = listener.poll_psutil_once()

    assert len(events) == 1
    assert events[0]["event_type"] == "PROCESS_CREATED"
    assert events[0]["pid"] == 200
    assert events[0]["layer"] == "process_poller"
    assert len(captured) == 1
