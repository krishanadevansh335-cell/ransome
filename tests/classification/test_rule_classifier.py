"""Phase 1 (C1.1-C1.4): Rule classifier table-driven, invariant, metamorphic, and tie-break tests."""

from __future__ import annotations

import copy
import json
import random
from pathlib import Path

import pytest

from backend.triage_engine import RANSOMWARE_TYPES, RansomwareType, classify_ransomware_type

FIXTURES = json.loads(
    (Path(__file__).resolve().parent / "fixtures" / "rule_classifier.json").read_text(encoding="utf-8")
)
VALID_ENUM_VALUES = {m.value for m in RansomwareType}


@pytest.mark.classification
@pytest.mark.parametrize("fixture", FIXTURES, ids=[f["id"] for f in FIXTURES])
def test_c1_1_rule_classifier_fixtures(fixture):
    inp = fixture["input"]
    res = classify_ransomware_type(
        features=inp.get("features"),
        evidence_bundle=inp.get("evidence_bundle"),
        alert=inp.get("alert"),
    )
    assert res["ransomware_type"] == fixture["expected"]["ransomware_type"]
    assert 0.0 <= float(res["confidence"]) <= 1.0


@pytest.mark.classification
def test_c1_2_invariants_200_seeded_inputs():
    rng = random.Random(20261204)
    observed_labels = set()

    for _ in range(200):
        feats = {
            "average_entropy": round(rng.uniform(0.0, 8.0), 2),
            "maximum_entropy": round(rng.uniform(0.0, 8.0), 2),
            "files_created": rng.randint(0, 15),
            "files_modified": rng.randint(0, 15),
            "files_deleted": rng.randint(0, 5),
            "files_renamed": rng.randint(0, 20),
            "renames_per_second": round(rng.uniform(0.0, 4.0), 2),
            "events_observed": rng.randint(0, 40),
            "unique_directories": rng.randint(0, 5),
        }
        ev = {
            "correlations": {"external_connections_count": rng.choice([0, 0, 1, 3])},
            "processes": {"processes": rng.choice([[], [{"cmdline": ["vssadmin", "delete"]}], [{"cmdline": ["rclone", "copy"]}]])},
            "windows_event_logs": {"events": rng.choice([[], [{"event_id": 13}]])},
        }
        snapshot_feats = copy.deepcopy(feats)
        snapshot_ev = copy.deepcopy(ev)

        res = classify_ransomware_type(features=feats, evidence_bundle=ev)

        # No mutation
        assert feats == snapshot_feats
        assert ev == snapshot_ev

        # Output contract & closure
        rtype = res["ransomware_type"]
        observed_labels.add(rtype)
        assert rtype in VALID_ENUM_VALUES
        assert isinstance(res["matched_indicators"], list)
        assert all(isinstance(s, str) for s in res["matched_indicators"])
        if rtype != RansomwareType.INSUFFICIENT_EVIDENCE.value:
            assert len(res["matched_indicators"]) >= 1

    assert observed_labels.issubset(VALID_ENUM_VALUES)


@pytest.mark.classification
def test_c1_2_determinism_100_calls():
    feats = {"average_entropy": 7.6, "maximum_entropy": 7.9, "files_renamed": 12}
    baseline = classify_ransomware_type(features=feats)
    for _ in range(100):
        assert classify_ransomware_type(features=feats) == baseline


@pytest.mark.classification
def test_c1_3_metamorphic_relations():
    """
    Metamorphic relations verified against rule intent:
    1. Adding high-entropy activity must not turn Crypto-Ransomware into Locker.
    2. Scaling all event/entropy/forensic signals to 0 yields INSUFFICIENT_EVIDENCE.
    3. Reordering process/event lists must not change the classification label.
    """
    crypto = classify_ransomware_type(
        features={"average_entropy": 7.5, "maximum_entropy": 7.8, "files_renamed": 8, "events_observed": 10}
    )
    assert crypto["ransomware_type"] == "Crypto-Ransomware"
    crypto_more = classify_ransomware_type(
        features={"average_entropy": 7.7, "maximum_entropy": 7.95, "files_renamed": 9, "events_observed": 11}
    )
    assert crypto_more["ransomware_type"] != "Locker Ransomware"

    zeroed = classify_ransomware_type(
        features={"average_entropy": 0.0, "maximum_entropy": 0.0, "files_renamed": 0, "events_observed": 0},
        evidence_bundle={},
    )
    assert zeroed["ransomware_type"] == "INSUFFICIENT_EVIDENCE"

    ev1 = {
        "processes": {"processes": [{"cmdline": ["rclone", "copy"]}, {"cmdline": ["vssadmin", "delete"]}]},
        "correlations": {"external_connections_count": 2},
    }
    ev2 = {
        "processes": {"processes": [{"cmdline": ["vssadmin", "delete"]}, {"cmdline": ["rclone", "copy"]}]},
        "correlations": {"external_connections_count": 2},
    }
    assert classify_ransomware_type(evidence_bundle=ev1)["ransomware_type"] == classify_ransomware_type(evidence_bundle=ev2)["ransomware_type"]


@pytest.mark.classification
def test_c1_4_tie_break_priority_crypto_wins_equal_score_ties():
    """
    Priority order in classify_ransomware_type:
    Highest score wins; on exact score ties, Crypto-Ransomware wins via
    `max(RANSOMWARE_TYPES, key=lambda t: (scores[t], t == CRYPTO_RANSOMWARE))`.
    """
    # Crypto (0.35 from files_renamed>=5) vs Double Extortion (0.35 from rclone) -> Crypto wins tie
    res = classify_ransomware_type(
        features={"files_renamed": 5, "events_observed": 5},
        evidence_bundle={"processes": {"processes": [{"cmdline": ["rclone.exe", "copy"]}]}},
    )
    assert res["ransomware_type"] == "Crypto-Ransomware"
