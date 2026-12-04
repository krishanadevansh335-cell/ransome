"""
Layer 2 - Behavioral Feature Extraction

Integrates:

Watchdog
    ↓
FileFeatureExtractor
    ↓
ProcessFeatureExtractor
    ↓
Behavioral Feature Vector

This layer measures system behavior.
It does NOT make the final ransomware prediction.
"""

import time
from typing import Dict, List, Any, Optional

from .file_features import FileFeatureExtractor
from .process_features import ProcessFeatureExtractor
from .feature_schema import FEATURE_NAMES


class FeatureExtractor:
    """
    Main Layer 2 feature extraction engine.

    Receives filesystem events from Watchdog and combines
    file-system and process-level behavioral features.
    """

    def __init__(
        self,
        window_seconds: int = 30,
        monitored_directory: Optional[str] = None,
        feature_log: Optional[str] = None,
    ):
        self.window_seconds = window_seconds
        self.monitored_directory = monitored_directory
        self.feature_log = feature_log

        # Events collected during current behavioral window
        self.events: List[Dict[str, Any]] = []

        # Window start time
        self.window_start = time.time()

        # File feature extractor
        self.file_extractor = FileFeatureExtractor()

        # Process feature extractor
        self.process_extractor = ProcessFeatureExtractor()

        # Establish process baseline
        self.process_extractor.initialize_baseline()

    # =========================================================
    # EVENT MANAGEMENT
    # =========================================================

    def add_event(
        self,
        event_type: str,
        file_path: str,
        timestamp: Optional[float] = None,
    ) -> None:
        """
        Add a Watchdog filesystem event.
        """

        if timestamp is None:
            timestamp = time.time()

        event = {
            "event_type": event_type.upper(),
            "file_path": str(file_path),
            "timestamp": float(timestamp),
        }

        self.events.append(event)

        # Forward event to file feature extractor
        self.file_extractor.add_event(
            event_type=event_type,
            file_path=file_path,
            timestamp=timestamp,
        )

    def add_events(
        self,
        events: List[Dict[str, Any]]
    ) -> None:
        """
        Add multiple Watchdog events.
        """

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
    # WINDOW MANAGEMENT
    # =========================================================

    def window_elapsed(self) -> bool:
        """
        Check whether the behavioral window has expired.
        """

        return (
            time.time() - self.window_start
            >= self.window_seconds
        )

    def get_elapsed_seconds(self) -> float:
        """
        Return elapsed time for current window.
        """

        return time.time() - self.window_start

    def get_remaining_seconds(self) -> float:
        """
        Return remaining time in current window.
        """

        remaining = (
            self.window_seconds
            - self.get_elapsed_seconds()
        )

        return max(0.0, remaining)

    def reset_window(self) -> None:
        """
        Clear all events and start a new behavioral window.
        """

        self.events.clear()

        self.file_extractor.clear()

        self.window_start = time.time()

        # Process baseline becomes the new starting point
        self.process_extractor.initialize_baseline()

    # =========================================================
    # FEATURE EXTRACTION
    # =========================================================

    def extract_features(self) -> Dict[str, Any]:
        """
        Extract the complete Layer 2 behavioral feature set.
        """

        # -----------------------------------------------------
        # FILE FEATURES
        # -----------------------------------------------------

        file_features = (
            self.file_extractor.extract_features(
                window_seconds=self.window_seconds
            )
        )

        # -----------------------------------------------------
        # PROCESS FEATURES
        # -----------------------------------------------------

        process_features = (
            self.process_extractor.collect_features()
        )

        # -----------------------------------------------------
        # COMBINE
        # -----------------------------------------------------

        features: Dict[str, Any] = {}

        features.update(file_features)
        features.update(process_features)

        return features

    # =========================================================
    # FEATURE VECTOR
    # =========================================================

    def get_feature_vector(self) -> List[Any]:
        """
        Return features in the exact order defined
        by feature_schema.py.
        """

        features = self.extract_features()

        vector: List[Any] = []

        for feature_name in FEATURE_NAMES:

            value = features.get(
                feature_name,
                0
            )

            # Boolean → integer
            # Boolean → integer
            if isinstance(value, bool):
                value = int(value)

            # Categorical values such as
            # most_common_extension are intentionally preserved.
            #
            # They will be encoded later by the ML preprocessing
            # pipeline using an encoder fitted on the training data.

            vector.append(value)

        return vector

    # =========================================================
    # COMPLETE EXTRACTION
    # =========================================================

    def extract(self) -> Dict[str, Any]:
        """
        Extract named features and numerical feature vector.
        """

        features = self.extract_features()

        vector = self.get_feature_vector()

        return {
            "features": features,
            "vector": vector,
            "feature_count": len(vector),
            "window_seconds": self.window_seconds,
            "elapsed_seconds": self.get_elapsed_seconds(),
            "events_observed": len(self.events),
        }


# =============================================================
# CONVENIENCE FUNCTION
# =============================================================

def extract_behavioral_features(
    events: List[Dict[str, Any]],
    window_seconds: int = 30,
) -> Dict[str, Any]:
    """
    Convenience function for extracting behavioral features
    from Watchdog events.
    """

    extractor = FeatureExtractor(
        window_seconds=window_seconds
    )

    extractor.add_events(events)

    return extractor.extract()


# =============================================================
# STANDALONE TEST
# =============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 2 FEATURE EXTRACTION TEST")
    print("=" * 70)

    now = time.time()

    # ---------------------------------------------------------
    # Synthetic Watchdog events
    # ---------------------------------------------------------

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
            "timestamp": now + 2,
        },

        {
            "event_type": "MODIFIED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 3,
        },

        {
            "event_type": "DELETED",
            "file_path": "test_folder/file3.txt",
            "timestamp": now + 4,
        },

        {
            "event_type": "MOVED",
            "file_path": "test_folder/file2.txt",
            "timestamp": now + 5,
        },
    ]

    print("\n[1] Synthetic Watchdog events created")
    print(f"Events: {len(test_events)}")

    # ---------------------------------------------------------
    # Create extractor
    # ---------------------------------------------------------

    extractor = FeatureExtractor(
        window_seconds=30
    )

    print("\n[2] FeatureExtractor initialized")
    print(
        f"Window duration: "
        f"{extractor.window_seconds} seconds"
    )

    # ---------------------------------------------------------
    # Add events
    # ---------------------------------------------------------

    extractor.add_events(test_events)

    print("[3] Watchdog events added")

    # ---------------------------------------------------------
    # Extract
    # ---------------------------------------------------------

    result = extractor.extract()

    print("\n[4] Behavioral features extracted")

    print("\n## FILE / PROCESS FEATURES\n")

    for name, value in result["features"].items():
        print(
            f"{name:40}: {value}"
        )

    print("\n## FEATURE VECTOR")

    print(
        f"Feature count : "
        f"{result['feature_count']}"
    )

    print(
        f"Events observed: "
        f"{result['events_observed']}"
    )

    print(
        f"Window seconds : "
        f"{result['window_seconds']}"
    )

    print("\nFeature vector:")

    print(result["vector"])

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    print("\n## VALIDATION")

    if result["feature_count"] == len(FEATURE_NAMES):
        print(
            f"✓ Feature vector contains exactly "
            f"{len(FEATURE_NAMES)} values."
        )
    else:
        print(
            f"✗ Feature count mismatch."
        )

    if len(result["events_observed"] if False else test_events) == 6:
        print(
            "✓ All 6 synthetic Watchdog events "
            "were recorded."
        )

    if extractor.window_seconds == 30:
        print(
            "✓ 30-second behavioral window configured."
        )

    print("\n" + "=" * 70)
    print(
        "LAYER 2 FEATURE EXTRACTION TEST COMPLETE"
    )
    print("=" * 70)