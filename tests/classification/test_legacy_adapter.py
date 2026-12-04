"""Phase 2 (C2.1-C2.3): Legacy adapter mapping coverage, cross-engine parity, and unknown-label rejection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.rulebook_engine import RANSOMWARE_TYPES, triage_threat
from backend.triage_engine import LEGACY_LABEL_MAP, RansomwareType, classify_ransomware_type

FIXTURES = json.loads(
    (Path(__file__).resolve().parent / "fixtures" / "rule_classifier.json").read_text(encoding="utf-8")
)
REVERSE_LEGACY_MAP = {legacy: canonical for canonical, legacy in LEGACY_LABEL_MAP.items()}


@pytest.mark.classification
def test_c2_1_legacy_mapping_covers_every_legacy_label():
    assert set(RANSOMWARE_TYPES.keys()).issubset(set(REVERSE_LEGACY_MAP.keys()))
    for legacy_key in RANSOMWARE_TYPES:
        canonical = REVERSE_LEGACY_MAP[legacy_key]
        assert isinstance(canonical, RansomwareType)


@pytest.mark.classification
@pytest.mark.parametrize("fixture", FIXTURES, ids=[f["id"] for f in FIXTURES])
def test_c2_2_cross_engine_parity(fixture):
    inp = fixture["input"]
    canonical_res = classify_ransomware_type(
        features=inp.get("features"),
        evidence_bundle=inp.get("evidence_bundle"),
        alert=inp.get("alert"),
    )
    legacy_res = triage_threat(
        features=inp.get("features"),
        evidence=inp.get("evidence_bundle"),
        prediction=inp.get("alert"),
    )
    assert REVERSE_LEGACY_MAP[legacy_res["ransomware_type"]].value == canonical_res["ransomware_type"]
    assert legacy_res["canonical_type"] == canonical_res["ransomware_type"]


@pytest.mark.classification
def test_c2_3_unknown_legacy_label_raises_value_error():
    unknown = "NOT_A_REAL_RANSOMWARE_TYPE"
    with pytest.raises(ValueError, match="NOT_A_REAL_RANSOMWARE_TYPE"):
        RansomwareType(unknown)
