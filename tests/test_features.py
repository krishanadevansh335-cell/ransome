import os
import sys
import shutil
import tempfile
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.feature_extraction import (
    calculate_entropy,
    extract_file_features,
    extract_behavior_features,
    extract_system_features,
    extract_features
)


@pytest.fixture
def temp_test_dir():
    temp_dir = tempfile.mkdtemp(prefix="feature_test_")
    yield temp_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


def test_calculate_entropy():
    """Verify Shannon entropy calculations."""
    assert calculate_entropy(b"") == 0.0
    assert calculate_entropy(b"AAAAAA") == 0.0
    # High entropy random data
    high_entropy_bytes = bytes(range(256))
    assert calculate_entropy(high_entropy_bytes) > 7.5


def test_extract_file_features_valid_file(temp_test_dir):
    """Verify extracting physical features from a valid test file."""
    file_path = os.path.join(temp_test_dir, "sample.txt")
    with open(file_path, "wb") as f:
        f.write(b"Hello Ransomware Detection Feature Extractor!\n" * 10)

    feats = extract_file_features(file_path)
    assert feats["file_exists"] is True
    assert feats["is_file"] is True
    assert feats["is_directory"] is False
    assert feats["file_size_bytes"] > 0
    assert feats["file_extension"] == ".txt"
    assert feats["entropy"] > 0.0
    assert feats["is_accessible"] is True
    assert feats["error"] is None


def test_extract_file_features_nonexistent(temp_test_dir):
    """Verify graceful error handling for nonexistent/deleted file."""
    file_path = os.path.join(temp_test_dir, "nonexistent_file.docx")
    feats = extract_file_features(file_path)
    assert feats["file_exists"] is False
    assert feats["is_accessible"] is False
    assert feats["error"] is not None
    assert "does not exist" in feats["error"]


def test_extract_file_features_directory(temp_test_dir):
    """Verify handling when path is a directory instead of a file."""
    feats = extract_file_features(temp_test_dir)
    assert feats["file_exists"] is True
    assert feats["is_directory"] is True
    assert feats["error"] == "Target path is a directory"


def test_extract_file_features_empty_path():
    """Verify handling when file path is empty or None."""
    feats = extract_file_features("")
    assert feats["error"] == "Empty file path provided"


def test_extract_behavior_features():
    """Verify extracting behavior features from sliding window events."""
    events = [
        {"event_type": "CREATED", "file_name": "invoice.pdf"},
        {"event_type": "MODIFIED", "file_name": "invoice.pdf"},
        {"event_type": "MODIFIED", "file_name": "data.csv"},
        {"event_type": "MOVED", "file_name": "data.csv"},
        {"event_type": "DELETED", "file_name": "old_backup.zip"}
    ]
    feats = extract_behavior_features(events, window_seconds=10.0)
    assert feats["total_events"] == 5
    assert feats["created_count"] == 1
    assert feats["modified_count"] == 2
    assert feats["moved_count"] == 1
    assert feats["deleted_count"] == 1
    assert feats["unique_extensions_count"] == 3
    assert feats["event_rate_per_second"] == 0.5


def test_extract_behavior_features_empty():
    """Verify behavior features with empty event list."""
    feats = extract_behavior_features([])
    assert feats["total_events"] == 0
    assert feats["event_rate_per_second"] == 0.0
    assert feats["created_count"] == 0


def test_extract_system_features():
    """Verify extracting system features."""
    feats = extract_system_features()
    assert "platform" in feats
    assert "cpu_count" in feats
    assert "timestamp" in feats
    assert feats["cpu_count"] >= 1


def test_combined_extract_features(temp_test_dir):
    """Verify combined extract_features output dictionary."""
    file_path = os.path.join(temp_test_dir, "test.log")
    with open(file_path, "w") as f:
        f.write("Log line 1\nLog line 2\n")

    events = [{"event_type": "CREATED", "file_name": "test.log"}]
    res = extract_features(file_path=file_path, events_window=events, window_seconds=15.0)

    assert "file_features" in res
    assert "behavior_features" in res
    assert "system_features" in res
    assert "extracted_at" in res
    assert res["file_features"]["file_exists"] is True
    assert res["behavior_features"]["total_events"] == 1
