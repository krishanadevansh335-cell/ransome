"""
C3.2 Trace & Baseline Metrics Generator (documented script).

Runs deterministic C0.3 scenarios through `BehavioralWindow` -> `ml_model.predict.predict`
and writes compact traces under `tests/classification/traces/ml_traces.json` (< 1 MB)
plus `tests/classification/baseline_metrics.json`.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml_model.monitoring.behavioral_window import BehavioralWindow
from ml_model.predict import predict
from tests.classification.scenarios import (
    benign_edit,
    bulk_copy_lowentropy,
    crypto_burst,
    locker_like,
)


def _run_scenario_trace(name: str, expected_ml: str, seed: int, fn, duration: float = 5.0) -> dict:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        bw = BehavioralWindow(duration_seconds=duration)
        bw.start()
        paths = fn(root, seed=seed)
        now = time.time()
        for idx, p in enumerate(paths):
            ev_type = "MOVED" if str(p).endswith(".locked") else "CREATED"
            bw.add_event(ev_type, str(p), timestamp=now + (idx * 0.01))
        res = bw.finalize()
        feats = res["features"]
        pred = predict(feats)
        return {
            "scenario": name,
            "seed": seed,
            "expected_ml": expected_ml,
            "features": feats,
            "predicted": pred["classification"],
            "probability": round(float(pred["ransomware_probability"]), 4),
        }


def main() -> None:
    traces = []
    for seed in (11, 22, 33):
        traces.append(_run_scenario_trace("benign_edit", "SAFE", seed, benign_edit))
        traces.append(_run_scenario_trace("bulk_copy_lowentropy", "SAFE", seed, bulk_copy_lowentropy))
        traces.append(_run_scenario_trace("crypto_burst", "RANSOMWARE", seed, crypto_burst))
        traces.append(_run_scenario_trace("locker_like", "SAFE", seed, locker_like))

    traces_dir = PROJECT_ROOT / "tests" / "classification" / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)
    (traces_dir / "ml_traces.json").write_text(json.dumps(traces, indent=2), encoding="utf-8")

    # Compute baseline metrics
    tp = sum(1 for t in traces if t["expected_ml"] == "RANSOMWARE" and t["predicted"] == "RANSOMWARE")
    fp = sum(1 for t in traces if t["expected_ml"] == "SAFE" and t["predicted"] == "RANSOMWARE")
    tn = sum(1 for t in traces if t["expected_ml"] == "SAFE" and t["predicted"] == "SAFE")
    fn = sum(1 for t in traces if t["expected_ml"] == "RANSOMWARE" and t["predicted"] == "SAFE")

    recall = round(tp / max(1, tp + fn), 4)
    fpr = round(fp / max(1, fp + tn), 4)
    precision = round(tp / max(1, tp + fp), 4)

    by_family = {}
    for fam in ("benign_edit", "bulk_copy_lowentropy", "crypto_burst", "locker_like"):
        fam_t = [t for t in traces if t["scenario"] == fam]
        probs = [t["probability"] for t in fam_t]
        by_family[fam] = {
            "count": len(fam_t),
            "min_prob": min(probs),
            "max_prob": max(probs),
            "mean_prob": round(sum(probs) / len(probs), 4),
        }

    baseline = {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "recall": recall,
        "false_positive_rate": fpr,
        "precision": precision,
        "families": by_family,
    }
    (PROJECT_ROOT / "tests" / "classification" / "baseline_metrics.json").write_text(
        json.dumps(baseline, indent=2), encoding="utf-8"
    )
    print("Generated", len(traces), "traces; baseline:", baseline)


if __name__ == "__main__":
    main()
