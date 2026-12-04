"""C0.2 fixture schema, rationale, reviewer, and minimum-count integrity tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.mark.classification
def test_c0_2_all_fixtures_have_rationale_and_reviewer():
    files = list(FIXTURES_DIR.glob("*.json"))
    assert len(files) >= 2
    total = 0
    for f in files:
        items = json.loads(f.read_text(encoding="utf-8"))
        assert isinstance(items, list)
        for item in items:
            total += 1
            assert item.get("id"), f"Missing id in {f}"
            assert item.get("surface"), f"Missing surface in {item.get('id')}"
            assert isinstance(item.get("rationale"), str) and len(item["rationale"].strip()) > 5, (
                f"Fixture {item.get('id')} lacks valid rationale"
            )
            assert isinstance(item.get("reviewed_by"), str) and len(item["reviewed_by"].strip()) > 0, (
                f"Fixture {item.get('id')} lacks reviewed_by"
            )
    assert total >= 70


@pytest.mark.classification
def test_c0_2_rule_classifier_minimum_counts():
    items = json.loads((FIXTURES_DIR / "rule_classifier.json").read_text(encoding="utf-8"))
    by_type = {}
    neg_count = 0
    bnd_count = 0
    for item in items:
        exp = item["expected"]["ransomware_type"]
        by_type[exp] = by_type.get(exp, 0) + 1
        if "negative" in item.get("tags", []) or "benign" in item.get("tags", []):
            neg_count += 1
        if "boundary" in item.get("tags", []):
            bnd_count += 1

    assert neg_count >= 20
    assert bnd_count >= 15
    for rtype in ("Crypto-Ransomware", "Locker Ransomware", "RaaS", "Modern / Double Extortion"):
        assert by_type.get(rtype, 0) >= 10, f"Fewer than 10 fixtures for {rtype}"
