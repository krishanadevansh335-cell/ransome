"""F2.4 tests: bounded read-only static pre-existing indicator scan in FolderCheckSession."""

from __future__ import annotations

import os
from unittest.mock import patch

from backend.detection_service import FolderCheckSession, scan_pre_existing_indicators


def test_f2_4_detects_pre_existing_indicators_when_no_live_events(tmp_path):
    for i in range(4):
        (tmp_path / f"victim_{i}.txt.locked").write_bytes(os.urandom(4096))
    (tmp_path / "HOW_TO_DECRYPT.txt").write_text("Send BTC to unlock")

    session = FolderCheckSession("qfc-prescan-1", str(tmp_path), duration_seconds=5.0)
    with patch.object(
        session.behavioral_window,
        "finalize",
        return_value={"events_observed": 0, "feature_count": 33, "features": {}},
    ):
        session._complete()

    data = session.to_dict()
    assert data["status"] == "NO_ACTIVITY_OBSERVED"
    assert data["classification_basis"] == "pre_existing_static_indicators"
    scan = data["pre_existing_scan"]
    assert scan["verdict_tag"] == "PRE_EXISTING_INDICATORS"
    assert scan["suspicious_extension_files"] == 4
    assert scan["ransom_note_matches"] == 1
    assert scan["high_entropy_files"] == 4
    assert scan["truncated"] is False


def test_f2_4_benign_directory_returns_none_verdict(tmp_path):
    (tmp_path / "readme.md").write_text("Normal documentation text.\n" * 5)
    scan = scan_pre_existing_indicators(str(tmp_path))
    assert scan["verdict_tag"] == "NONE"
    assert scan["suspicious_extension_files"] == 0
    assert scan["ransom_note_matches"] == 0
    assert scan["truncated"] is False


def test_f2_4_enforces_max_files_limit_and_truncates(tmp_path, monkeypatch):
    for i in range(15):
        (tmp_path / f"doc_{i}.txt").write_text(f"sample {i}")

    monkeypatch.setenv("ARGUS_FOLDER_SCAN_MAX_FILES", "5")
    scan = scan_pre_existing_indicators(str(tmp_path))
    assert scan["files_scanned"] == 5
    assert scan["truncated"] is True
    assert scan["truncation_reason"] == "max_files"
    assert scan["max_files_limit"] == 5
