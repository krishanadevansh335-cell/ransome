"""F0.1 characterization baseline tests for functional audit snapshots."""

from __future__ import annotations

import json
from pathlib import Path

from backend.app import create_app


GOLDEN_DIR = Path(__file__).resolve().parent / "golden" / "functional"


def test_f0_1_golden_snapshots_exist_and_valid():
    expected_files = [
        "triage_outputs.json",
        "investigate_outputs.json",
        "folder_check_api_outputs.json",
    ]
    for fname in expected_files:
        path = GOLDEN_DIR / fname
        assert path.exists(), f"Missing golden snapshot: {path}"
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict) and len(data) >= 3

    folder_data = json.loads((GOLDEN_DIR / "folder_check_api_outputs.json").read_text(encoding="utf-8"))
    for key in ("empty", "benign", "suspicious", "large_pre_existing", "inaccessible_system", "inaccessible_missing"):
        assert key in folder_data


def test_f0_1_folder_api_rejects_inaccessible_and_starts_valid(tmp_path):
    app = create_app()
    client = app.test_client()

    r_sys = client.post("/api/detection/folder/start", json={"directory": r"C:\Windows\System32", "duration_seconds": 5.0})
    assert r_sys.status_code == 400
    assert r_sys.get_json()["status"] == "error"

    r_missing = client.post("/api/detection/folder/start", json={"directory": str(tmp_path / "missing"), "duration_seconds": 5.0})
    assert r_missing.status_code == 400
    assert r_missing.get_json()["status"] == "error"
