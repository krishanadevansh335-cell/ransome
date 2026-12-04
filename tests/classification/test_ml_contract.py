"""Phase 3 (C3.1-C3.3): Black-box ML contract, recorded-trace regression gate, and window-sensitivity xfail."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES
from ml_model.predict import predict

CLASS_DIR = Path(__file__).resolve().parent
TRACES_PATH = CLASS_DIR / "traces" / "ml_traces.json"
BASELINE_PATH = CLASS_DIR / "baseline_metrics.json"


@pytest.mark.classification
def test_c3_1_ml_contract_and_determinism():
    assert len(FEATURE_NAMES) == 33
    traces = json.loads(TRACES_PATH.read_text(encoding="utf-8"))
    sample_feats = traces[0]["features"]

    baseline = predict(sample_feats)
    assert baseline["classification"] in {"SAFE", "RANSOMWARE"}
    assert 0.0 <= float(baseline["ransomware_probability"]) <= 1.0

    for _ in range(10):
        again = predict(sample_feats)
        assert again["classification"] == baseline["classification"]
        assert again["ransomware_probability"] == baseline["ransomware_probability"]


@pytest.mark.classification
def test_c3_1_missing_or_nan_features_rejected():
    with pytest.raises((ValueError, TypeError)):
        predict({})

    traces = json.loads(TRACES_PATH.read_text(encoding="utf-8"))
    bad_feats = dict(traces[0]["features"])
    bad_feats["average_entropy"] = float("nan")
    with pytest.raises((ValueError, TypeError)):
        predict(bad_feats)


@pytest.mark.classification
def test_c3_2_recorded_trace_regression_gate():
    assert TRACES_PATH.stat().st_size < 1_000_000
    traces = json.loads(TRACES_PATH.read_text(encoding="utf-8"))
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))

    tp = fp = tn = fn = 0
    for t in traces:
        pred = predict(t["features"])["classification"]
        exp = t["expected_ml"]
        if exp == "RANSOMWARE" and pred == "RANSOMWARE":
            tp += 1
        elif exp == "SAFE" and pred == "RANSOMWARE":
            fp += 1
        elif exp == "SAFE" and pred == "SAFE":
            tn += 1
        else:
            fn += 1

    recall = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    assert recall >= float(baseline["recall"]) - 0.05
    assert fpr <= float(baseline["false_positive_rate"]) + 0.02


@pytest.mark.classification
@pytest.mark.xfail(strict=True, reason="F2.3/P2.2 root cause pending: 25-file urandom burst scores SAFE (<0.69) in ML layer")
def test_c3_3_burst_window_sensitivity():
    traces = json.loads(TRACES_PATH.read_text(encoding="utf-8"))
    burst_feats = dict(next(t["features"] for t in traces if t["scenario"] == "crypto_burst"))
    # Compare 5s rate vs 15s-diluted rate
    feats_15s = dict(burst_feats)
    for k in ("events_per_second", "creations_per_second", "modifications_per_second", "deletions_per_second", "renames_per_second"):
        feats_15s[k] = float(burst_feats[k]) / 3.0

    p5 = predict(burst_feats)["classification"]
    p15 = predict(feats_15s)["classification"]
    assert p5 == "RANSOMWARE" and p15 == "RANSOMWARE"
