"""T1.4 tests: consolidated runbook_engine matches golden snapshots identically."""

from __future__ import annotations

import json
from pathlib import Path

from backend.app import create_app
from backend.rulebook_engine import get_rulebook_for_type as adapter_get_rulebook
from backend.rulebook_engine import rulebook_executor
from backend.runbook_engine import get_rulebook_for_type as canonical_get_rulebook


def test_t1_4_consolidated_rulebooks_match_golden_snapshots_exactly():
    golden_path = Path("tests/golden/rulebooks_v1.json")
    assert golden_path.exists()
    golden = json.loads(golden_path.read_text(encoding="utf-8"))

    for rtype, expected in golden.items():
        assert canonical_get_rulebook(rtype) == expected
        assert adapter_get_rulebook(rtype) == expected


def test_t1_4_detection_rulebook_endpoint_works_via_consolidated_executor():
    rec = rulebook_executor.trigger("Crypto-Ransomware", session_id="t14-test", async_exec=False)
    app = create_app()
    client = app.test_client()
    resp = client.get(f"/api/detection/rulebook/{rec['execution_id']}")
    assert resp.status_code == 200
    assert resp.get_json()["ransomware_type"] == "CRYPTO_RANSOMWARE"
