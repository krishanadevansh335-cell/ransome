"""
F2.3 Diagnostic Script: Compare 33-feature vectors, ML probabilities, and Layer 4 risk scores
across:
  1) FolderCheckSession (5s window)
  2) FolderCheckSession (30s window)
  3) SystemMonitorService (live Watchdog + Layer 6A/6B)

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\diagnostics\\diagnose_folder_check.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES
from ml_model.monitoring.behavioral_window import BehavioralWindow
from ml_model.monitoring.unified_telemetry import UnifiedTelemetry
from backend.detection_service import FolderCheckSession


def run_burst(target_dir: Path, count: int = 25) -> None:
    for i in range(count):
        src = target_dir / f"sample_{i}.txt"
        src.write_bytes(os.urandom(4096))
        src.rename(target_dir / f"sample_{i}.txt.locked")


def run_diagnostic() -> dict:
    results = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # 1. FolderCheckSession 5s with live Watchdog
        d5 = root / "fc_5s"
        d5.mkdir()
        s5 = FolderCheckSession("diag-5s", str(d5), duration_seconds=5.0)
        s5.start()
        time.sleep(0.4)
        run_burst(d5, count=25)
        while s5.status in ("STARTING", "OBSERVING"):
            time.sleep(0.2)
        results["folder_check_5s"] = {
            "events_observed": s5.events_observed,
            "features": s5.features,
            "prediction": s5.prediction,
            "risk_decision": s5.risk_decision,
            "triage": s5.triage,
            "classification_basis": s5.classification_basis,
        }

        # 2. Same burst scored against 30s BehavioralWindow + empty vs populated Layer 6
        bw30 = BehavioralWindow(duration_seconds=30.0)
        bw30.start()
        for i in range(25):
            dst = d5 / f"sample_{i}.txt.locked"
            bw30.add_event("CREATED", str(d5 / f"sample_{i}.txt"), timestamp=time.time())
            bw30.add_event("MODIFIED", str(d5 / f"sample_{i}.txt"), timestamp=time.time())
            bw30.add_event("MOVED", str(dst), timestamp=time.time())
        res30 = bw30.finalize()
        ut = UnifiedTelemetry(
            jsonl_path=root / "diag_30s.jsonl",
            auto_prediction=True,
            auto_risk_decision=True,
            auto_alert=False,
        )
        rec30_no_l6 = ut.build_and_save_record(layer2=res30, layer6a={}, layer6b={})
        rec30_with_l6 = ut.build_and_save_record(
            layer2=res30,
            layer6a={"vssadmin_detected": False, "vss_activity_detected": False, "suspicious_process_activity": True},
            layer6b={"suspicious_activity": True, "honeypot_activity_detected": True, "events_observed": 2, "files_modified": 1, "files_renamed": 1, "files_deleted": 0},
        )
        results["window_30s_no_layer6"] = {
            "events_observed": res30["events_observed"],
            "features": res30["features"],
            "prediction": rec30_no_l6["prediction"],
            "risk_decision": rec30_no_l6["risk_decision"],
        }
        results["window_30s_with_layer6"] = {
            "events_observed": res30["events_observed"],
            "prediction": rec30_with_l6["prediction"],
            "risk_decision": rec30_with_l6["risk_decision"],
        }

    # Compute key differences across all 33 features
    f5 = results["folder_check_5s"]["features"]
    f30 = results["window_30s_no_layer6"]["features"]
    feature_diff = {}
    for name in FEATURE_NAMES:
        v5 = f5.get(name)
        v30 = f30.get(name)
        if v5 != v30:
            feature_diff[name] = {"5s_live": v5, "30s_synthetic": v30}
    results["feature_diff_5s_vs_30s"] = feature_diff
    return results


if __name__ == "__main__":
    report = run_diagnostic()
    print(json.dumps(report, indent=2, default=str))
