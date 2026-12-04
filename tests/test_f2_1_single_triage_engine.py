"""F2.1 tests: single canonical triage engine alignment across callers."""

from __future__ import annotations

import pytest

from backend.rulebook_engine import (
    PHASED_RULEBOOKS,
    get_rulebook_for_type,
    rulebook_executor,
    triage_threat,
)
from backend.triage_engine import LEGACY_LABEL_MAP, RansomwareType, classify_ransomware_type


@pytest.mark.parametrize(
    "features,evidence,expected_canonical,expected_legacy",
    [
        (
            {},
            {},
            RansomwareType.INSUFFICIENT_EVIDENCE.value,
            "INSUFFICIENT_EVIDENCE",
        ),
        (
            {"average_entropy": 7.8, "maximum_entropy": 7.95, "files_renamed": 25},
            {},
            RansomwareType.CRYPTO_RANSOMWARE.value,
            "CRYPTO_RANSOMWARE",
        ),
        (
            {"average_entropy": 4.2, "maximum_entropy": 5.0, "files_renamed": 0, "events_observed": 5},
            {"registry_startup_change": True},
            RansomwareType.LOCKER_RANSOMWARE.value,
            "LOCKER_RANSOMWARE",
        ),
        (
            {"average_entropy": 5.0, "maximum_entropy": 6.0, "unique_directories": 4},
            {"shadow_copy_tamper": True},
            RansomwareType.RAAS.value,
            "RAAS",
        ),
        (
            {"average_entropy": 5.0, "maximum_entropy": 6.0, "files_renamed": 2},
            {"outbound_network_spike": True},
            RansomwareType.DOUBLE_EXTORTION.value,
            "DOUBLE_EXTORTION",
        ),
    ],
)
def test_f2_1_triage_threat_delegates_to_canonical_engine(features, evidence, expected_canonical, expected_legacy):
    res = triage_threat(features=features, evidence=evidence)
    assert res["ransomware_type"] == expected_legacy
    assert res["canonical_type"] == expected_canonical
    assert res["label_version"] == "2.0"
    assert res["triage_source"] == "triage_engine_v2"

    # Rulebook trigger & get_rulebook_for_type work seamlessly for both canonical & legacy labels
    rb_canonical = get_rulebook_for_type(expected_canonical)
    rb_legacy = get_rulebook_for_type(expected_legacy)
    assert rb_canonical["ransomware_type"] == rb_legacy["ransomware_type"]
    assert set(rb_canonical["phases"].keys()) == {"Containment", "Isolation", "Recovery", "Reporting"}

    exec_rec = rulebook_executor.trigger(ransomware_type=expected_canonical, async_exec=False)
    assert exec_rec["ransomware_type"] == expected_legacy
    assert exec_rec["status"] == "COMPLETED"
    assert "INSUFFICIENT_EVIDENCE" in PHASED_RULEBOOKS


def test_f2_1_insufficient_evidence_does_not_default_to_crypto():
    rb = get_rulebook_for_type("INSUFFICIENT_EVIDENCE")
    assert rb["ransomware_type"] == "INSUFFICIENT_EVIDENCE"
    res_direct = classify_ransomware_type({}, {}, {})
    res_adapter = triage_threat({}, {}, {})
    assert LEGACY_LABEL_MAP[RansomwareType(res_direct["ransomware_type"])] == res_adapter["ransomware_type"]
