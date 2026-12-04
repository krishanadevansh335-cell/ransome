"""T2.3 tests: multi-root Watchdog monitoring via ARGUS_MONITORED_DIRECTORIES, root tagging, and exclusions."""

from __future__ import annotations

import time

from backend.monitor import SystemMonitorService


def _wait_until(predicate, timeout: float = 6.0, interval: float = 0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    return predicate()


def test_t2_3_multi_root_observers_tag_events_and_filter_exclusions(tmp_path, monkeypatch):
    root_a = tmp_path / "root_a"
    root_b = tmp_path / "root_b"
    root_a.mkdir()
    root_b.mkdir()
    excluded_dir = root_a / "node_modules"
    excluded_dir.mkdir()

    monkeypatch.setenv("ARGUS_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("ARGUS_HONEYPOT_ENABLED", "false")
    monkeypatch.setenv("ARGUS_MONITOR_EXCLUDES", "node_modules,.git,__pycache__")
    monkeypatch.setenv("ARGUS_MONITORED_DIRECTORIES", f"{root_a};{root_b}")

    svc = SystemMonitorService(auto_collect_evidence=False)
    try:
        assert svc.start() is True
        assert _wait_until(lambda: svc.is_ready is True)
        assert len(svc.observers) == 2

        (root_a / "alpha.txt").write_text("a", encoding="utf-8")
        (root_b / "beta.txt").write_text("b", encoding="utf-8")
        (excluded_dir / "ignored.js").write_text("x", encoding="utf-8")

        found = _wait_until(
            lambda: (
                any(e.get("file_name") == "alpha.txt" for e in svc.events_buffer)
                and any(e.get("file_name") == "beta.txt" for e in svc.events_buffer)
            )
        )
        assert found is True

        events = list(svc.events_buffer)
        alpha = next(e for e in events if e.get("file_name") == "alpha.txt")
        beta = next(e for e in events if e.get("file_name") == "beta.txt")
        assert alpha["monitored_root"] == str(root_a.resolve())
        assert beta["monitored_root"] == str(root_b.resolve())
        assert not any(e.get("file_name") == "ignored.js" for e in events)
    finally:
        svc.stop()


def test_t2_3_rejects_drive_root_in_multi_root(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_SETTINGS_PATH", str(tmp_path / "settings.json"))
    svc = SystemMonitorService(auto_collect_evidence=False)
    assert svc.start(directories=[str(tmp_path), "C:\\"]) is False
