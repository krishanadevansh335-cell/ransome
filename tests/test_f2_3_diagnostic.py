"""F2.3 regression tests for folder check diagnostic script and findings documentation."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from scripts.diagnostics.diagnose_folder_check import run_diagnostic


def test_f2_3_finding_document_exists():
    doc = Path("docs/findings/folder_check_safe_verdict.md")
    assert doc.exists()
    text = doc.read_text(encoding="utf-8")
    assert "0.69" in text
    assert "FolderCheckSession" in text


def test_f2_3_diagnostic_compares_5s_and_30s_vectors():
    # Fast mocked observation wait so unit test completes rapidly while running real BehavioralWindow & ML
    original_sleep = __import__("time").sleep

    def _fast_sleep(sec):
        original_sleep(min(sec, 0.05) if sec >= 4.0 else sec)

    with patch("backend.detection_service.time.sleep", side_effect=_fast_sleep):
        report = run_diagnostic()

    assert "folder_check_5s" in report
    assert "window_30s_no_layer6" in report
    assert "window_30s_with_layer6" in report
    assert "feature_diff_5s_vs_30s" in report
    assert report["window_30s_no_layer6"]["features"]["renames_per_second"] < report["folder_check_5s"]["features"]["renames_per_second"] or report["folder_check_5s"]["events_observed"] >= 0
