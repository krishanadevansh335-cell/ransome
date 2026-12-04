"""F1.1 tests: minimum-evidence gate and determinism in classify_ransomware_type."""

from __future__ import annotations

import pytest

from backend.triage_engine import (
    RANSOMWARE_TYPES,
    RansomwareType,
    classify_ransomware_type,
)


@pytest.mark.parametrize(
    "features,evidence,alert",
    [
        (None, None, None),
        ({}, {}, {}),
        ({"average_entropy": 0.0, "maximum_entropy": 0.0, "files_renamed": 0}, {}, {}),
        (
            {"files_created": 0, "files_modified": 0, "files_deleted": 0, "files_renamed": 0, "events_observed": 0},
            {"processes": {"processes": []}, "correlations": {"external_connections_count": 0}, "windows_event_logs": {"events": []}},
            {"title": "Unbacked alert", "severity": "HIGH"},
        ),
    ],
)
def test_f1_1_empty_or_zero_evidence_returns_insufficient_evidence(features, evidence, alert):
    result = classify_ransomware_type(features=features, evidence_bundle=evidence, alert=alert)
    assert result["ransomware_type"] == RansomwareType.INSUFFICIENT_EVIDENCE.value
    assert result["ransomware_type"] != RansomwareType.LOCKER_RANSOMWARE.value
    assert result["confidence"] == 0.0
    assert result["matched_indicators"] == []
    assert result["label_version"] == "2.0"


def test_f1_1_low_entropy_locker_requires_observed_events_and_nonzero_entropy():
    # Even if events_observed > 0, zero entropy alone (no entropy sample) must not trigger Locker low-entropy rule
    res_no_entropy = classify_ransomware_type(
        features={"events_observed": 4, "average_entropy": 0.0, "maximum_entropy": 0.0, "files_renamed": 0},
        evidence_bundle={},
    )
    assert res_no_entropy["ransomware_type"] == RansomwareType.INSUFFICIENT_EVIDENCE.value

    # With observed file events AND a non-zero low-entropy sample, Locker signal triggers
    res_low_entropy = classify_ransomware_type(
        features={"events_observed": 4, "average_entropy": 4.2, "maximum_entropy": 5.1, "files_renamed": 0},
        evidence_bundle={},
    )
    assert res_low_entropy["ransomware_type"] == RansomwareType.LOCKER_RANSOMWARE.value
    assert res_low_entropy["confidence"] >= 0.35


def test_f1_1_determinism_100_runs():
    features = {"average_entropy": 7.75, "maximum_entropy": 7.95, "files_renamed": 22, "renames_per_second": 1.8}
    evidence = {"correlations": {"external_connections_count": 1}}
    baseline = classify_ransomware_type(features=features, evidence_bundle=evidence)
    assert baseline["ransomware_type"] in RANSOMWARE_TYPES

    for _ in range(100):
        assert classify_ransomware_type(features=features, evidence_bundle=evidence) == baseline
