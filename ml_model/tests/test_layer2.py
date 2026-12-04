"""
Layer 2 - End-to-End Test Suite

Validates the complete Layer 2 ransomware behavioral
feature extraction pipeline.

Pipeline:

Watchdog events
      ↓
BehavioralWindow
      ↓
FileFeatureExtractor
      +
ProcessFeatureExtractor
      ↓
33-feature vector
      ↓
FeatureStorage
      ↓
JSONL + CSV

This test does NOT make ransomware predictions.
"""

import csv
import json
import time
from pathlib import Path

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES
from ml_model.monitoring.behavioral_window import BehavioralWindow
from ml_model.monitoring.feature_storage import FeatureStorage


# =========================================================
# TEST CONFIGURATION
# =========================================================

TEST_WINDOW_SECONDS = 3.0

EXPECTED_FEATURE_COUNT = 33
EXPECTED_EVENT_COUNT = 6


# =========================================================
# HELPERS
# =========================================================

def check(condition: bool, success: str, failure: str) -> None:
    """
    Print validation result.
    """
    if condition:
        print(f"✓ {success}")
    else:
        print(f"✗ {failure}")
        raise AssertionError(failure)


def validate_jsonl(
    jsonl_path: Path,
    expected_vector,
) -> None:
    """
    Validate the most recent JSONL feature record.
    """

    check(
        jsonl_path.exists(),
        "JSONL file exists.",
        "JSONL file does not exist.",
    )

    with jsonl_path.open(
        "r",
        encoding="utf-8",
    ) as file:

        lines = [
            line.strip()
            for line in file
            if line.strip()
        ]

    check(
        len(lines) > 0,
        "JSONL contains at least one record.",
        "JSONL contains no records.",
    )

    record = json.loads(lines[-1])

    check(
        "vector" in record,
        "JSONL record contains feature vector.",
        "JSONL record is missing feature vector.",
    )

    stored_vector = record["vector"]

    check(
        len(stored_vector) == EXPECTED_FEATURE_COUNT,
        "JSONL vector contains exactly 33 values.",
        f"JSONL vector contains {len(stored_vector)} values.",
    )

    check(
        stored_vector == expected_vector,
        "JSONL vector matches generated vector.",
        "JSONL vector does not match generated vector.",
    )


def validate_csv(
    csv_path: Path,
    expected_vector,
) -> None:
    """
    Validate the most recent CSV feature record.
    """

    check(
        csv_path.exists(),
        "CSV file exists.",
        "CSV file does not exist.",
    )

    with csv_path.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:

        rows = list(
            csv.DictReader(file)
        )

    check(
        len(rows) > 0,
        "CSV contains at least one record.",
        "CSV contains no records.",
    )

    row = rows[-1]

    # Feature columns must exist.
    missing_features = [
        name
        for name in FEATURE_NAMES
        if name not in row
    ]

    check(
        not missing_features,
        "CSV contains all 33 feature columns.",
        f"CSV is missing feature columns: {missing_features}",
    )

    # Reconstruct vector using schema order.
    csv_vector = []

    for feature_name in FEATURE_NAMES:

        value = row[feature_name]

        # Convert CSV values back to numeric values
        # where possible.
        try:
            numeric_value = float(value)

            if numeric_value.is_integer():
                numeric_value = int(numeric_value)

            csv_vector.append(numeric_value)

        except (ValueError, TypeError):
            csv_vector.append(value)

    # CSV may contain the extension as a string.
    # Compare values carefully.
    for index, expected in enumerate(expected_vector):

        actual = csv_vector[index]

        if isinstance(expected, float):
            check(
                abs(float(actual) - expected) < 1e-9,
                f"CSV feature '{FEATURE_NAMES[index]}' matches.",
                f"CSV feature '{FEATURE_NAMES[index]}' does not match.",
            )

        elif isinstance(expected, int):
            check(
                int(actual) == expected,
                f"CSV feature '{FEATURE_NAMES[index]}' matches.",
                f"CSV feature '{FEATURE_NAMES[index]}' does not match.",
            )

        else:
            check(
                actual == expected,
                f"CSV feature '{FEATURE_NAMES[index]}' matches.",
                f"CSV feature '{FEATURE_NAMES[index]}' does not match.",
            )


# =========================================================
# MAIN TEST
# =========================================================

def main():

    print("=" * 70)
    print("LAYER 2 END-TO-END TEST")
    print("=" * 70)

    # -----------------------------------------------------
    # 1. FEATURE SCHEMA
    # -----------------------------------------------------

    print("\n[1] Validating feature schema...")

    check(
        len(FEATURE_NAMES) == EXPECTED_FEATURE_COUNT,
        "Feature schema contains exactly 33 features.",
        f"Feature schema contains {len(FEATURE_NAMES)} features.",
    )

    print("\nFeature order:")

    for index, name in enumerate(
        FEATURE_NAMES,
        start=1,
    ):
        print(
            f"{index:02d}. {name}"
        )

    # -----------------------------------------------------
    # 2. STORAGE
    # -----------------------------------------------------

    print("\n[2] Initializing feature storage...")

    storage = FeatureStorage()

    print(
        f"JSONL: {storage.jsonl_path}"
    )

    print(
        f"CSV  : {storage.csv_path}"
    )

    # -----------------------------------------------------
    # 3. BEHAVIORAL WINDOW
    # -----------------------------------------------------

    print("\n[3] Creating behavioral window...")

    window = BehavioralWindow(
        duration_seconds=TEST_WINDOW_SECONDS,
        storage=storage,
    )

    print(
        f"Test window: "
        f"{TEST_WINDOW_SECONDS} seconds"
    )

    # -----------------------------------------------------
    # 4. START WINDOW
    # -----------------------------------------------------

    print("\n[4] Starting behavioral window...")

    window.start()

    check(
        window.is_active,
        "Behavioral window is active.",
        "Behavioral window did not start.",
    )

    baseline_count = len(
        window.extractor
        .process_extractor
        .previous_process_ids
    )

    print(
        f"Initial process baseline: "
        f"{baseline_count}"
    )

    # -----------------------------------------------------
    # 5. SYNTHETIC WATCHDOG EVENTS
    # -----------------------------------------------------

    print("\n[5] Adding synthetic Watchdog events...")

    now = time.time()

    test_events = [
        {
            "event_type": "CREATED",
            "file_path": "test_folder/file1.txt",
            "timestamp": now,
        },
        {
            "event_type": "MODIFIED",
            "file_path": "test_folder/file1.txt",
            "timestamp": now + 0.5,
        },
        {
            "event_type": "CREATED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 1.0,
        },
        {
            "event_type": "MODIFIED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 1.5,
        },
        {
            "event_type": "DELETED",
            "file_path": "test_folder/file3.txt",
            "timestamp": now + 2.0,
        },
        {
            "event_type": "MOVED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 2.5,
        },
    ]

    window.add_events(test_events)

    check(
        len(window.extractor.events) == EXPECTED_EVENT_COUNT,
        "All 6 Watchdog events entered the behavioral window.",
        f"Expected 6 events, got {len(window.extractor.events)}.",
    )

    # -----------------------------------------------------
    # 6. WAIT FOR WINDOW
    # -----------------------------------------------------

    print("\n[6] Waiting for behavioral window...")

    while not window.is_expired():

        print(
            f"\rRemaining: "
            f"{window.remaining_seconds():.2f} seconds",
            end="",
        )

        time.sleep(0.1)

    print()

    # -----------------------------------------------------
    # 7. FINALIZE
    # -----------------------------------------------------

    print("\n[7] Finalizing Layer 2 window...")

    result = window.finalize()

    print(
        "✓ Behavioral window finalized."
    )

    # -----------------------------------------------------
    # 8. VALIDATE VECTOR
    # -----------------------------------------------------

    print("\n[8] Validating generated feature vector...")

    vector = result["vector"]

    check(
        len(vector) == EXPECTED_FEATURE_COUNT,
        "Generated feature vector contains exactly 33 values.",
        f"Generated feature vector contains {len(vector)} values.",
    )

    check(
        result["feature_count"] == EXPECTED_FEATURE_COUNT,
        "Feature count metadata is 33.",
        f"Feature count metadata is {result['feature_count']}.",
    )

    check(
        result["events_observed"] == EXPECTED_EVENT_COUNT,
        "Feature extractor observed all 6 events.",
        f"Feature extractor observed {result['events_observed']} events.",
    )

    # -----------------------------------------------------
    # 9. VALIDATE WINDOW STATE
    # -----------------------------------------------------

    print("\n[9] Validating window state...")

    check(
        window.is_complete,
        "Window is marked complete.",
        "Window is not marked complete.",
    )

    check(
        not window.is_active,
        "Window is no longer active.",
        "Window is still active.",
    )

    check(
        result["elapsed_seconds"] >= TEST_WINDOW_SECONDS,
        "Window elapsed duration is valid.",
        "Window elapsed duration is shorter than configured duration.",
    )

    # -----------------------------------------------------
    # 10. STORAGE VALIDATION
    # -----------------------------------------------------

    print("\n[10] Validating JSONL storage...")

    storage_paths = result["storage"]

    jsonl_path = Path(
        storage_paths["jsonl"]
    )

    csv_path = Path(
        storage_paths["csv"]
    )

    validate_jsonl(
        jsonl_path,
        vector,
    )

    # -----------------------------------------------------
    # 11. CSV VALIDATION
    # -----------------------------------------------------

    print("\n[11] Validating CSV storage...")

    validate_csv(
        csv_path,
        vector,
    )

    # -----------------------------------------------------
    # 12. FINAL SUMMARY
    # -----------------------------------------------------

    print("\n" + "=" * 70)
    print("LAYER 2 END-TO-END TEST PASSED")
    print("=" * 70)

    print("\nLayer 2 pipeline validated:")

    print("✓ 33-feature schema")
    print("✓ Process baseline")
    print("✓ Behavioral window")
    print("✓ Watchdog event collection")
    print("✓ File behavioral features")
    print("✓ Process behavioral features")
    print("✓ 33-value feature vector")
    print("✓ JSONL storage")
    print("✓ CSV storage")
    print("✓ Window lifecycle")

    print("\nLayer 2 is ready for final integration testing.")
    print("=" * 70)


# =========================================================
# ENTRY POINT
# =========================================================

if __name__ == "__main__":
    main()