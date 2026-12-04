"""T1.1 tests: DecoyManager adapter wiring ml_model.monitoring.honeypot into SystemMonitorService."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from backend.monitor import SystemMonitorService
from backend.services.decoy_manager import DecoyManager


def _wait_until(predicate, timeout: float = 6.0, interval: float = 0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    return predicate()


def test_t1_1_decoy_lifecycle_layer6b_signal_and_idempotent_cleanup(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monitored = tmp_path / "watched"
    monitored.mkdir()
    user_file = monitored / "real_user_report.txt"
    user_file.write_text("user content", encoding="utf-8")

    svc = SystemMonitorService(auto_collect_evidence=False)
    try:
        assert svc.start(directory=str(monitored)) is True
        assert _wait_until(lambda: svc.is_ready is True)

        # Decoys deployed inside _rg_decoy without second Observer
        deployed = svc.decoy_manager.deployed_paths
        assert len(deployed) >= 5
        assert all(Path(p).exists() for p in deployed)
        assert svc.decoy_manager._honeypot.observer is None

        # Modify a decoy -> Watchdog captures -> Layer 6B signal fires
        target_decoy = Path(deployed[0])
        with open(target_decoy, "a", encoding="utf-8") as fh:
            fh.write("simulated ransomware overwrite\n")

        hit = _wait_until(
            lambda: svc._collect_layer6b_signals({}).get("honeypot_activity_detected") is True
        )
        assert hit is True
        l6b = svc._collect_layer6b_signals({})
        assert l6b["suspicious_activity"] is True
        assert l6b["files_modified"] >= 1
    finally:
        svc.stop()

    # Decoys removed, user file preserved, cleanup is idempotent
    assert all(not Path(p).exists() for p in deployed)
    assert user_file.exists() and user_file.read_text(encoding="utf-8") == "user content"
    assert svc.decoy_manager.cleanup() == []


def test_t1_1_gate_disabled_and_refuses_system_root(tmp_path, monkeypatch):
    mgr = DecoyManager()
    ok_sys, files_sys, err_sys = mgr.deploy(r"C:\Windows\System32")
    assert ok_sys is False
    assert files_sys == []
    assert "system" in (err_sys or "").lower() or "invalid" in (err_sys or "").lower() or "protected" in (err_sys or "").lower()

    monkeypatch.setenv("ARGUS_HONEYPOT_ENABLED", "false")
    target = tmp_path / "disabled_dir"
    target.mkdir()
    ok_dis, files_dis, reason = mgr.deploy(str(target))
    assert ok_dis is False
    assert files_dis == []
    assert "disabled" in (reason or "").lower()
