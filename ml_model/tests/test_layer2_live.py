"""
Layer 2 - REAL WATCHDOG INTEGRATION TEST

Tests the actual filesystem pipeline:

Real filesystem activity
        ↓
Watchdog
        ↓
BehavioralWindow
        ↓
FileFeatureExtractor
        +
ProcessFeatureExtractor
        ↓
33-feature vector
        ↓
JSONL + CSV

This test does NOT make ransomware predictions.
"""

import csv
import json
import shutil
import threading
import time
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES
from ml_model.monitoring.behavioral_window import BehavioralWindow
from ml_model.monitoring.feature_storage import FeatureStorage


# =========================================================
# CONFIGURATION
# =========================================================

TEST_DURATION = 30.0

TEST_FOLDER = (
    Path(__file__).resolve().parent.parent
    / "monitoring"
    / "test_folder"
)

EXPECTED_FEATURE_COUNT = 33


# =========================================================
# WATCHDOG HANDLER
# =========================================================

class TestWatchdogHandler(FileSystemEventHandler):
    """
    Sends real Watchdog filesystem events directly
    into the Layer 2 BehavioralWindow.
    """

    def __init__(self, behavioral_window):
        super().__init__()

        self.behavioral_window = behavioral_window

        self.event_count = 0

    def _add_event(
        self,
        event_type,
        path,
    ):
        """
        Forward a Watchdog event to the behavioral window.
        """

        if not self.behavioral_window.is_active:
            return

        self.behavioral_window.add_event(
            event_type=event_type,
            file_path=str(path),
            timestamp=time.time(),
        )

        self.event_count += 1

        print(
            f"\n  WATCHDOG → {event_type:<8} "
            f"{path}"
        )

    def on_created(self, event):

        if not event.is_directory:
            self._add_event(
                "CREATED",
                event.src_path,
            )

    def on_modified(self, event):

        if not event.is_directory:
            self._add_event(
                "MODIFIED",
                event.src_path,
            )

    def on_deleted(self, event):

        if not event.is_directory:
            self._add_event(
                "DELETED",
                event.src_path,
            )

    def on_moved(self, event):

        if not event.is_directory:
            self._add_event(
                "MOVED",
                event.dest_path,
            )


# =========================================================
# TEST FILE ACTIVITY
# =========================================================

def generate_real_file_activity():
    """
    Create genuine filesystem activity inside the
    monitored test directory.
    """

    print("\n[5] Generating REAL filesystem activity...")

    # -----------------------------------------------------
    # File 1 - create + modify
    # -----------------------------------------------------

    file1 = TEST_FOLDER / "live_test_1.txt"

    print(
        f"\n  Creating: {file1.name}"
    )

    file1.write_text(
        "Layer 2 real Watchdog integration test.\n",
        encoding="utf-8",
    )

    time.sleep(1)

    print(
        f"  Modifying: {file1.name}"
    )

    with file1.open(
        "a",
        encoding="utf-8",
    ) as file:

        file.write(
            "Additional data written to the file.\n"
        )

    # -----------------------------------------------------
    # File 2 - create + modify
    # -----------------------------------------------------

    file2 = TEST_FOLDER / "live_test_2.txt"

    time.sleep(1)

    print(
        f"\n  Creating: {file2.name}"
    )

    file2.write_text(
        "Second test file.\n",
        encoding="utf-8",
    )

    time.sleep(1)

    print(
        f"  Modifying: {file2.name}"
    )

    with file2.open(
        "a",
        encoding="utf-8",
    ) as file:

        file.write(
            "More test data.\n"
        )

    # -----------------------------------------------------
    # File 3 - create then rename
    # -----------------------------------------------------

    file3 = TEST_FOLDER / "live_test_3.txt"

    time.sleep(1)

    print(
        f"\n  Creating: {file3.name}"
    )

    file3.write_text(
        "Rename test file.\n",
        encoding="utf-8",
    )

    time.sleep(1)

    renamed_file = (
        TEST_FOLDER / "live_test_3_renamed.txt"
    )

    print(
        f"  Renaming: "
        f"{file3.name} → "
        f"{renamed_file.name}"
    )

    file3.rename(renamed_file)

    # -----------------------------------------------------
    # Delete renamed file
    # -----------------------------------------------------

    time.sleep(1)

    print(
        f"\n  Deleting: "
        f"{renamed_file.name}"
    )

    renamed_file.unlink(
        missing_ok=True
    )

    print(
        "\n✓ Real filesystem activity generated."
    )


# =========================================================
# CLEANUP
# =========================================================

def cleanup_test_folder():
    """
    Remove files created by this test.
    """

    patterns = [
        "live_test_*.txt",
        "live_test_*_renamed.txt",
    ]

    for pattern in patterns:

        for path in TEST_FOLDER.glob(pattern):

            try:

                if path.is_file():
                    path.unlink()

                elif path.is_dir():
                    shutil.rmtree(path)

            except OSError:
                pass


# =========================================================
# STORAGE VALIDATION
# =========================================================

def validate_storage(
    result,
    vector,
):
    """
    Verify that the generated vector was correctly
    persisted to JSONL and CSV.
    """

    print(
        "\n[9] Validating persisted Layer 2 data..."
    )

    storage_paths = result["storage"]

    jsonl_path = Path(
        storage_paths["jsonl"]
    )

    csv_path = Path(
        storage_paths["csv"]
    )

    # -----------------------------------------------------
    # JSONL
    # -----------------------------------------------------

    if not jsonl_path.exists():
        raise AssertionError(
            "JSONL file does not exist."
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

    if not lines:
        raise AssertionError(
            "JSONL contains no records."
        )

    record = json.loads(
        lines[-1]
    )

    stored_vector = record["vector"]

    if len(stored_vector) != EXPECTED_FEATURE_COUNT:
        raise AssertionError(
            "JSONL vector does not contain 33 features."
        )

    if stored_vector != vector:
        raise AssertionError(
            "JSONL vector differs from generated vector."
        )

    print(
        "✓ JSONL contains correct 33-feature vector."
    )

    # -----------------------------------------------------
    # CSV
    # -----------------------------------------------------

    if not csv_path.exists():
        raise AssertionError(
            "CSV file does not exist."
        )

    with csv_path.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:

        rows = list(
            csv.DictReader(file)
        )

    if not rows:
        raise AssertionError(
            "CSV contains no records."
        )

    row = rows[-1]

    missing = [
        name
        for name in FEATURE_NAMES
        if name not in row
    ]

    if missing:
        raise AssertionError(
            f"CSV missing features: {missing}"
        )

    print(
        "✓ CSV contains all 33 feature columns."
    )


# =========================================================
# MAIN TEST
# =========================================================

def main():

    print("=" * 70)
    print("LAYER 2 REAL WATCHDOG INTEGRATION TEST")
    print("=" * 70)

    # -----------------------------------------------------
    # Prepare directory
    # -----------------------------------------------------

    print("\n[1] Preparing test directory...")

    TEST_FOLDER.mkdir(
        parents=True,
        exist_ok=True,
    )

    cleanup_test_folder()

    print(
        f"Monitoring directory:\n"
        f"{TEST_FOLDER}"
    )

    # -----------------------------------------------------
    # Storage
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
    # Behavioral window
    # -----------------------------------------------------

    print(
        "\n[3] Creating 30-second behavioral window..."
    )

    window = BehavioralWindow(
        duration_seconds=TEST_DURATION,
        storage=storage,
    )

    # -----------------------------------------------------
    # Start window
    # -----------------------------------------------------

    print(
        "\n[4] Starting behavioral window..."
    )

    window.start()

    print(
        f"✓ Window started."
    )

    print(
        f"Initial process baseline: "
        f"{len(window.extractor.process_extractor.previous_process_ids)}"
    )

    # -----------------------------------------------------
    # Watchdog
    # -----------------------------------------------------

    handler = TestWatchdogHandler(
        behavioral_window=window
    )

    observer = Observer()

    observer.schedule(
        handler,
        str(TEST_FOLDER),
        recursive=False,
    )

    observer.start()

    print(
        "✓ Watchdog observer started."
    )

    print(
        "\nWatchdog is now monitoring:"
    )

    print(TEST_FOLDER)

    # -----------------------------------------------------
    # Generate real activity
    # -----------------------------------------------------

    activity_thread = threading.Thread(
        target=generate_real_file_activity,
        daemon=True,
    )

    activity_thread.start()

    # -----------------------------------------------------
    # Wait for full window
    # -----------------------------------------------------

    print(
        "\n[6] Running 30-second behavioral window..."
    )

    try:

        while not window.is_expired():

            print(
                f"\rRemaining: "
                f"{window.remaining_seconds():.2f} seconds"
                f" | Watchdog events: "
                f"{handler.event_count}",
                end="",
            )

            time.sleep(0.1)

    finally:

        observer.stop()
        observer.join()

    print()

    # -----------------------------------------------------
    # Finalize
    # -----------------------------------------------------

    print(
        "\n[7] Finalizing behavioral window..."
    )

    result = window.finalize()

    print(
        "✓ Window finalized."
    )

    # -----------------------------------------------------
    # Results
    # -----------------------------------------------------

    print(
        "\n[8] REAL WATCHDOG RESULTS"
    )

    print("-" * 70)

    print(
        f"Watchdog events captured : "
        f"{handler.event_count}"
    )

    print(
        f"Events in Layer 2 window : "
        f"{result['events_observed']}"
    )

    print(
        f"Feature count            : "
        f"{result['feature_count']}"
    )

    print(
        f"Configured duration      : "
        f"{TEST_DURATION:.2f} seconds"
    )

    print(
        f"Actual elapsed           : "
        f"{result['elapsed_seconds']:.3f} seconds"
    )

    print("\nFilesystem features:")

    features = result["features"]

    print(
        f"  Created  : "
        f"{features['files_created']}"
    )

    print(
        f"  Modified : "
        f"{features['files_modified']}"
    )

    print(
        f"  Deleted  : "
        f"{features['files_deleted']}"
    )

    print(
        f"  Renamed  : "
        f"{features['files_renamed']}"
    )

    print(
        f"  Unique files : "
        f"{features['unique_files_affected']}"
    )

    print("\nProcess features:")

    print(
        f"  Process count : "
        f"{features['process_count']}"
    )

    print(
        f"  New processes : "
        f"{features['new_process_count']}"
    )

    print(
        f"  CPU usage     : "
        f"{features['cpu_usage_percent']}"
    )

    print(
        f"  Memory usage  : "
        f"{features['memory_usage_percent']}"
    )

    # -----------------------------------------------------
    # Validate
    # -----------------------------------------------------

    print(
        "\n[9] Validating persisted Layer 2 data..."
    )

    vector = result["vector"]

    if len(vector) != EXPECTED_FEATURE_COUNT:
        raise AssertionError(
            f"Expected 33 features, got {len(vector)}."
        )

    print(
        "✓ Feature vector contains exactly 33 values."
    )

    if handler.event_count == 0:
        raise AssertionError(
            "Watchdog captured zero filesystem events."
        )

    print(
        "✓ Real Watchdog captured filesystem events."
    )

    if result["events_observed"] != handler.event_count:
        raise AssertionError(
            "Watchdog event count and Layer 2 event count differ."
        )

    print(
        "✓ All Watchdog events entered the same Layer 2 window."
    )

    if not window.is_complete:
        raise AssertionError(
            "Behavioral window was not marked complete."
        )

    print(
        "✓ Behavioral window completed."
    )

    if window.is_active:
        raise AssertionError(
            "Behavioral window is still active."
        )

    print(
        "✓ Behavioral window is inactive."
    )

    validate_storage(
        result,
        vector,
    )

    # -----------------------------------------------------
    # Cleanup
    # -----------------------------------------------------

    print(
        "\n[10] Cleaning test files..."
    )

    cleanup_test_folder()

    print(
        "✓ Test files cleaned up."
    )

    # -----------------------------------------------------
    # Final result
    # -----------------------------------------------------

    print("\n" + "=" * 70)
    print("REAL WATCHDOG LAYER 2 TEST PASSED")
    print("=" * 70)

    print(
        "\nLayer 2 is now validated with REAL filesystem events."
    )

    print(
        "\n✓ Watchdog"
    )

    print(
        "✓ 30-second behavioral window"
    )

    print(
        "✓ File telemetry"
    )

    print(
        "✓ Process telemetry"
    )

    print(
        "✓ 33-feature vector"
    )

    print(
        "✓ JSONL persistence"
    )

    print(
        "✓ CSV persistence"
    )

    print(
        "\nLayer 2 is ready for Layer 3."
    )

    print("=" * 70)


if __name__ == "__main__":
    main()