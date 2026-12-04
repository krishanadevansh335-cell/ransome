"""
Layer 2 - Behavioral Window

Coordinates:

Watchdog
    ↓
30-second behavioral window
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

This module does NOT make ransomware predictions.
"""

import time
from typing import Dict, List, Any, Optional

from ml_model.feature_extraction.feature_extractor import FeatureExtractor
from ml_model.feature_extraction.feature_schema import FEATURE_NAMES
from ml_model.monitoring.feature_storage import FeatureStorage


class BehavioralWindow:
    """
    Manages one Layer 2 behavioral window.

    Watchdog filesystem events and process telemetry
    belong to the same behavioral window.
    """

    def __init__(
        self,
        duration_seconds: float = 30.0,
        storage: Optional[FeatureStorage] = None,
    ):
        self.duration_seconds = float(duration_seconds)

        if self.duration_seconds <= 0:
            raise ValueError(
                "duration_seconds must be greater than 0."
            )

        # -----------------------------------------------------
        # Layer 2 Feature Extractor
        # -----------------------------------------------------

        self.extractor = FeatureExtractor(
            window_seconds=self.duration_seconds
        )

        # -----------------------------------------------------
        # Feature Storage
        # -----------------------------------------------------

        self.storage = storage or FeatureStorage()

        # -----------------------------------------------------
        # Window State
        # -----------------------------------------------------

        self.window_start: Optional[float] = None
        self.window_end: Optional[float] = None

        self.is_active = False
        self.is_complete = False

        self.last_result: Optional[Dict[str, Any]] = None

    # =========================================================
    # START WINDOW
    # =========================================================

    def start(self) -> None:
        """
        Start a new behavioral window.

        A new process baseline is established here so that
        process creation/termination measurements belong to
        this exact behavioral window.
        """

        self.window_start = time.time()
        self.window_end = None

        self.is_active = True
        self.is_complete = False

        self.last_result = None

        # Reset file events and window timing.
        self.extractor.reset_window()

        # -----------------------------------------------------
        # Establish process baseline for THIS window
        # -----------------------------------------------------

        self.extractor.process_extractor.initialize_baseline()

    # =========================================================
    # ADD WATCHDOG EVENT
    # =========================================================

    def add_event(
        self,
        event_type: str,
        file_path: str,
        timestamp: Optional[float] = None,
    ) -> None:
        """
        Add one Watchdog filesystem event to the
        current behavioral window.
        """

        if not self.is_active:
            raise RuntimeError(
                "Cannot add event: behavioral window is not active."
            )

        if timestamp is None:
            timestamp = time.time()

        # -----------------------------------------------------
        # Ignore events arriving after the window has expired.
        # -----------------------------------------------------

        if timestamp > (
            self.window_start + self.duration_seconds
        ):
            return

        self.extractor.add_event(
            event_type=event_type,
            file_path=file_path,
            timestamp=timestamp,
        )

    # =========================================================
    # ADD MULTIPLE EVENTS
    # =========================================================

    def add_events(
        self,
        events: List[Dict[str, Any]],
    ) -> None:
        """
        Add multiple Watchdog events to the same window.
        """

        if not self.is_active:
            raise RuntimeError(
                "Cannot add events: behavioral window is not active."
            )

        for event in events:
            self.add_event(
                event_type=event["event_type"],
                file_path=event["file_path"],
                timestamp=event.get(
                    "timestamp",
                    time.time()
                ),
            )

    # =========================================================
    # WINDOW STATUS
    # =========================================================

    def elapsed_seconds(self) -> float:
        """
        Return elapsed time since the window started.
        """

        if self.window_start is None:
            return 0.0

        return max(
            time.time() - self.window_start,
            0.0
        )

    def remaining_seconds(self) -> float:
        """
        Return remaining time in the current window.
        """

        if not self.is_active:
            return 0.0

        remaining = (
            self.duration_seconds
            - self.elapsed_seconds()
        )

        return max(
            remaining,
            0.0
        )

    def is_expired(self) -> bool:
        """
        Return True when the configured behavioral
        window duration has elapsed.
        """

        if not self.is_active:
            return False

        return (
            self.elapsed_seconds()
            >= self.duration_seconds
        )

    # =========================================================
    # FINALIZE WINDOW
    # =========================================================

    def finalize(self) -> Dict[str, Any]:
        """
        Finalize the current behavioral window.

        Steps:

        1. Capture final window timestamp.
        2. Extract Layer 2 features.
        3. Build the 33-feature vector.
        4. Validate feature count.
        5. Save JSONL + CSV.
        6. Mark window complete.
        """

        if not self.is_active:
            raise RuntimeError(
                "Cannot finalize: behavioral window is not active."
            )

        # -----------------------------------------------------
        # Capture final timestamp ONCE
        # -----------------------------------------------------

        self.window_end = time.time()

        actual_elapsed = max(
            self.window_end - self.window_start,
            0.001
        )

        # -----------------------------------------------------
        # Extract Layer 2 features
        # -----------------------------------------------------

        result = self.extractor.extract()

        features = result["features"]
        vector = result["vector"]

        # -----------------------------------------------------
        # Validate feature count
        # -----------------------------------------------------

        expected_count = len(FEATURE_NAMES)

        if len(vector) != expected_count:
            raise ValueError(
                "Invalid Layer 2 feature vector. "
                f"Expected {expected_count} features, "
                f"received {len(vector)}."
            )

        # -----------------------------------------------------
        # Validate feature names
        # -----------------------------------------------------

        if len(features) < expected_count:
            raise ValueError(
                "Layer 2 feature dictionary is incomplete. "
                f"Expected at least {expected_count} features, "
                f"received {len(features)}."
            )

        # -----------------------------------------------------
        # Number of events in this window
        # -----------------------------------------------------

        events_observed = len(
            self.extractor.events
        )

        # -----------------------------------------------------
        # Save JSONL + CSV
        # -----------------------------------------------------

        self.storage.save_window(
            features=features,
            vector=vector,
            window_duration=self.duration_seconds,
            events_observed=events_observed,
            feature_names=FEATURE_NAMES,
        )

        # -----------------------------------------------------
        # Build final result
        # -----------------------------------------------------

        result.update(
            {
                "window_start": self.window_start,
                "window_end": self.window_end,

                # Actual runtime duration
                "elapsed_seconds": actual_elapsed,

                # Configured behavioral window
                "window_duration": self.duration_seconds,

                "saved": True,

                "storage": self.storage.get_paths(),
            }
        )

        # -----------------------------------------------------
        # Update window state
        # -----------------------------------------------------

        self.is_active = False
        self.is_complete = True

        self.last_result = result

        return result

    # =========================================================
    # FINALIZE IF EXPIRED
    # =========================================================

    def finalize_if_expired(
        self,
    ) -> Optional[Dict[str, Any]]:
        """
        Automatically finalize the behavioral window
        when the configured duration has expired.

        Returns:
            Completed result if finalized.
            None if the window is still active.
        """

        if not self.is_active:
            return None

        if self.is_expired():
            return self.finalize()

        return None

    # =========================================================
    # RESET
    # =========================================================

    def reset(self) -> None:
        """
        Reset the behavioral window.

        The next call to start() will establish a new
        process baseline.
        """

        self.extractor.reset_window()

        self.window_start = None
        self.window_end = None

        self.is_active = False
        self.is_complete = False

        self.last_result = None


# =============================================================
# TEST
# =============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 2 LIVE WINDOW -> JSONL / CSV TEST")
    print("=" * 70)

    # ---------------------------------------------------------
    # Create storage
    # ---------------------------------------------------------

    storage = FeatureStorage()

    print("\n[1] Feature storage initialized")

    print(
        f"JSONL: {storage.jsonl_path}"
    )

    print(
        f"CSV  : {storage.csv_path}"
    )

    # ---------------------------------------------------------
    # Create short test window
    # ---------------------------------------------------------

    window = BehavioralWindow(
        duration_seconds=5,
        storage=storage,
    )

    print("\n[2] Behavioral window created")
    print("Test duration: 5 seconds")

    # ---------------------------------------------------------
    # Start window
    # ---------------------------------------------------------

    window.start()

    print("\n[3] Behavioral window started")

    print(
        "Initial process baseline: "
        f"{len(window.extractor.process_extractor.previous_process_ids)}"
    )

    # ---------------------------------------------------------
    # Synthetic Watchdog events
    # ---------------------------------------------------------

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
            "timestamp": now + 1,
        },
        {
            "event_type": "CREATED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 1,
        },
        {
            "event_type": "MODIFIED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 2,
        },
        {
            "event_type": "DELETED",
            "file_path": "test_folder/file3.txt",
            "timestamp": now + 2,
        },
        {
            "event_type": "MOVED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 3,
        },
    ]

    window.add_events(test_events)

    print("\n[4] Synthetic Watchdog events added")
    print(
        f"Events added: {len(test_events)}"
    )

    # ---------------------------------------------------------
    # Wait for expiration
    # ---------------------------------------------------------

    print(
        "\n[5] Waiting for behavioral window to complete..."
    )

    while not window.is_expired():

        print(
            f"\rRemaining: "
            f"{window.remaining_seconds():.2f} seconds",
            end=""
        )

        time.sleep(0.1)

    print()

    # ---------------------------------------------------------
    # Finalize
    # ---------------------------------------------------------

    print("\n[6] Finalizing behavioral window...")

    result = window.finalize()

    print("✓ Behavioral window finalized")

    # ---------------------------------------------------------
    # Results
    # ---------------------------------------------------------

    print("\n## STORAGE RESULT")

    print(
        f"Feature count       : "
        f"{result['feature_count']}"
    )

    print(
        f"Events observed     : "
        f"{result['events_observed']}"
    )

    print(
        f"Configured window   : "
        f"{result['window_duration']} seconds"
    )

    print(
        f"Actual elapsed      : "
        f"{result['elapsed_seconds']:.3f} seconds"
    )

    print(
        f"Saved               : "
        f"{result['saved']}"
    )

    print("\nStorage files:")

    print(
        f"JSONL: "
        f"{result['storage']['jsonl']}"
    )

    print(
        f"CSV  : "
        f"{result['storage']['csv']}"
    )

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    print("\n## VALIDATION")

    if result["feature_count"] == 33:
        print(
            "✓ Feature vector contains exactly 33 values."
        )
    else:
        print(
            "✗ Incorrect feature count."
        )

    if result["events_observed"] == 6:
        print(
            "✓ All 6 Watchdog events were recorded."
        )
    else:
        print(
            "✗ Event count is incorrect."
        )

    if result["saved"]:
        print(
            "✓ Feature vector saved to JSONL and CSV."
        )
    else:
        print(
            "✗ Feature vector was not saved."
        )

    if window.is_complete:
        print(
            "✓ Window marked complete."
        )
    else:
        print(
            "✗ Window was not marked complete."
        )

    if not window.is_active:
        print(
            "✓ Window is no longer active."
        )
    else:
        print(
            "✗ Window is still active."
        )

    print("\n" + "=" * 70)
    print("LIVE WINDOW STORAGE TEST COMPLETE")
    print("=" * 70)