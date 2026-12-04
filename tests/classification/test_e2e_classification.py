"""Phase 6 (C6.1-C6.3): End-to-end Folder Check API, read-only hash guarantee, and Monitor consistency."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Dict

import pytest

from backend.app import create_app
from backend.monitor import SystemMonitorService
from backend.triage_engine import classify_ransomware_type
from tests.classification.scenarios import benign_edit, crypto_burst, empty, preexisting_encrypted


def _snapshot_hashes(directory: Path) -> Dict[str, str]:
    hashes: Dict[str, str] = {}
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            hashes[str(p.relative_to(directory))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def _run_folder_api(client, target_dir: Path, activity_fn=None) -> dict:
    resp = client.post("/api/detection/folder/start", json={"directory": str(target_dir), "duration_seconds": 5.0})
    assert resp.status_code == 202
    sid = resp.get_json()["session_id"]

    if activity_fn is not None:
        time.sleep(0.4)
        activity_fn(target_dir)

    deadline = time.time() + 15.0
    while time.time() < deadline:
        poll = client.get(f"/api/detection/folder/{sid}").get_json()
        if poll.get("status") not in ("STARTING", "OBSERVING"):
            return poll
        time.sleep(0.25)
    raise TimeoutError(f"Folder check session {sid} timed out")


@pytest.mark.classification
@pytest.mark.slow
def test_c6_1_folder_check_api_scenarios_and_readonly_guarantee(tmp_path):
    app = create_app()
    client = app.test_client()

    # 1. empty
    d_empty = tmp_path / "empty"
    d_empty.mkdir()
    res_empty = _run_folder_api(client, d_empty, lambda d: empty(d, seed=1))
    assert res_empty["status"] == "NO_ACTIVITY_OBSERVED"
    assert res_empty.get("triage") is None

    # 2. benign_edit
    d_benign = tmp_path / "benign"
    d_benign.mkdir()
    res_benign = _run_folder_api(client, d_benign, lambda d: benign_edit(d, seed=42))
    assert res_benign["status"] == "COMPLETED"
    assert res_benign.get("triage") is None or res_benign["triage"]["ransomware_type"] == "INSUFFICIENT_EVIDENCE"

    # 3. crypto_burst
    d_crypto = tmp_path / "crypto"
    d_crypto.mkdir()
    res_crypto = _run_folder_api(client, d_crypto, lambda d: crypto_burst(d, seed=42, n=25))
    assert res_crypto["status"] == "COMPLETED"
    assert res_crypto.get("triage") is not None
    assert res_crypto["triage"]["ransomware_type"] == "CRYPTO_RANSOMWARE"

    # 4. preexisting_encrypted (read-only hash check before & after)
    d_pre = tmp_path / "preexisting"
    d_pre.mkdir()
    preexisting_encrypted(d_pre, seed=42, n=50)
    before_hashes = _snapshot_hashes(d_pre)
    res_pre = _run_folder_api(client, d_pre)
    after_hashes = _snapshot_hashes(d_pre)
    assert before_hashes == after_hashes
    assert res_pre["status"] == "NO_ACTIVITY_OBSERVED"
    assert res_pre["pre_existing_scan"]["verdict_tag"] == "PRE_EXISTING_INDICATORS"


@pytest.mark.classification
@pytest.mark.slow
def test_c6_2_and_c6_3_monitor_path_matches_rule_classifier(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("ARGUS_HONEYPOT_ENABLED", "false")
    watch_dir = tmp_path / "monitored"
    watch_dir.mkdir()

    svc = SystemMonitorService(auto_collect_evidence=False)
    try:
        assert svc.start(directory=str(watch_dir)) is True
        deadline = time.time() + 5.0
        while time.time() < deadline and not svc.is_ready:
            time.sleep(0.05)
        assert svc.is_ready is True

        crypto_burst(watch_dir, seed=7, n=25)
        ev_deadline = time.time() + 5.0
        while time.time() < ev_deadline and svc.window_event_count < 25:
            time.sleep(0.05)
        record = svc._finalize_window()
        assert record is not None
        feats = record["layer2"]["features"]
        rule_res = classify_ransomware_type(features=feats)
        assert rule_res["ransomware_type"] == "Crypto-Ransomware"
    finally:
        svc.stop()
