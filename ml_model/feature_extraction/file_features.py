"""
File-system behavioral feature extraction for Layer 2.

This module processes events collected by Watchdog and calculates
file-related behavioral features for ransomware detection.

It does NOT make a ransomware prediction.
It only produces behavioral measurements.
"""

from collections import Counter
from pathlib import Path
from typing import Dict, List, Any

from .entropy import calculate_file_entropy


class FileFeatureExtractor:
    """
    Extract file-system behavioral features from Watchdog events.
    """

    def __init__(self):
        self.events: List[Dict[str, Any]] = []

    # ---------------------------------------------------------
    # EVENT MANAGEMENT
    # ---------------------------------------------------------

    def add_event(
        self,
        event_type: str,
        file_path: str,
        timestamp: float
    ) -> None:
        """
        Add a filesystem event to the current behavioral window.

        Parameters
        ----------
        event_type : str
            CREATED, MODIFIED, DELETED, or MOVED.

        file_path : str
            Path of the affected file.

        timestamp : float
            Event timestamp.
        """

        event = {
            "event_type": event_type.upper(),
            "file_path": str(file_path),
            "timestamp": float(timestamp),
        }

        self.events.append(event)

    def add_events(
        self,
        events: List[Dict[str, Any]]
    ) -> None:
        """
        Add multiple filesystem events.
        """

        for event in events:
            self.add_event(
                event_type=event["event_type"],
                file_path=event["file_path"],
                timestamp=event["timestamp"],
            )

    def clear(self) -> None:
        """
        Clear events from the current behavioral window.
        """

        self.events.clear()

    # ---------------------------------------------------------
    # EVENT COUNTS
    # ---------------------------------------------------------

    def _get_event_counts(self) -> Dict[str, int]:
        """
        Count filesystem events by type.
        """

        counts = Counter(
            event["event_type"]
            for event in self.events
        )

        return {
            "files_created": counts.get("CREATED", 0),
            "files_modified": counts.get("MODIFIED", 0),
            "files_deleted": counts.get("DELETED", 0),
            "files_renamed": counts.get("MOVED", 0),
        }

    # ---------------------------------------------------------
    # UNIQUE FILES
    # ---------------------------------------------------------

    def _get_unique_files(self) -> int:
        """
        Count unique files affected during the behavioral window.
        """

        paths = {
            event["file_path"]
            for event in self.events
        }

        return len(paths)

    # ---------------------------------------------------------
    # FILE EXTENSIONS
    # ---------------------------------------------------------

    def _get_extensions(self) -> Counter:
        """
        Count file extensions involved in the behavioral window.
        """

        extensions = Counter()

        for event in self.events:
            path = Path(event["file_path"])

            extension = path.suffix.lower()

            if extension:
                extensions[extension] += 1

        return extensions

    # ---------------------------------------------------------
    # FILE SIZE + ENTROPY
    # ---------------------------------------------------------

    def _get_file_statistics(self) -> Dict[str, float]:
        """
        Calculate file-size and entropy statistics.

        Deleted files may no longer exist when the feature
        extractor processes the event. Such files are skipped
        safely.

        The same file is processed only once per behavioral window.
        """

        sizes = []
        entropies = []

        processed_paths = set()

        for event in self.events:

            file_path = event["file_path"]

            # Avoid repeatedly reading the same file.
            if file_path in processed_paths:
                continue

            processed_paths.add(file_path)

            path = Path(file_path)

            try:

                if not path.is_file():
                    continue

                size = path.stat().st_size

                sizes.append(size)

                entropy = calculate_file_entropy(
                    file_path
                )

                entropies.append(entropy)

            except (
                OSError,
                IOError,
                PermissionError
            ):
                continue

        # File-size statistics
        if sizes:

            total_size = sum(sizes)

            average_size = (
                total_size / len(sizes)
            )

            maximum_size = max(sizes)

        else:

            total_size = 0
            average_size = 0.0
            maximum_size = 0

        # Entropy statistics
        if entropies:

            average_entropy = (
                sum(entropies) / len(entropies)
            )

            maximum_entropy = max(entropies)

        else:

            average_entropy = 0.0
            maximum_entropy = 0.0

        return {
            "total_observed_size": total_size,
            "average_file_size": average_size,
            "maximum_file_size": maximum_size,
            "average_entropy": average_entropy,
            "maximum_entropy": maximum_entropy,
        }

    # ---------------------------------------------------------
    # FEATURE EXTRACTION
    # ---------------------------------------------------------

    def extract_features(
        self,
        window_seconds: float = 30.0
    ) -> Dict[str, Any]:
        """
        Extract all file-system behavioral features.

        Parameters
        ----------
        window_seconds : float
            Duration of the current behavioral window.

            Default:
                30 seconds

        Returns
        -------
        dict
            Dictionary containing file behavioral features.
        """

        counts = self._get_event_counts()

        extensions = self._get_extensions()

        statistics = self._get_file_statistics()

        created = counts["files_created"]
        modified = counts["files_modified"]
        deleted = counts["files_deleted"]
        renamed = counts["files_renamed"]

        total_events = len(self.events)

        # -----------------------------------------------------
        # WINDOW DURATION
        # -----------------------------------------------------

        # Prevent division by zero.
        window_seconds = max(
            float(window_seconds),
            0.001
        )

        # -----------------------------------------------------
        # EVENT RATES
        # -----------------------------------------------------

        events_per_second = (
            total_events / window_seconds
        )

        creations_per_second = (
            created / window_seconds
        )

        modifications_per_second = (
            modified / window_seconds
        )

        deletions_per_second = (
            deleted / window_seconds
        )

        renames_per_second = (
            renamed / window_seconds
        )

        # -----------------------------------------------------
        # RATIOS
        # -----------------------------------------------------

        if created > 0:

            modification_to_creation_ratio = (
                modified / created
            )

            deletion_to_creation_ratio = (
                deleted / created
            )

            rename_to_creation_ratio = (
                renamed / created
            )

        else:

            modification_to_creation_ratio = 0.0
            deletion_to_creation_ratio = 0.0
            rename_to_creation_ratio = 0.0

        # -----------------------------------------------------
        # DESTRUCTIVE ACTIVITY
        # -----------------------------------------------------

        destructive_events = (
            deleted + renamed
        )

        if total_events > 0:

            destructive_activity_ratio = (
                destructive_events / total_events
            )

        else:

            destructive_activity_ratio = 0.0

        # -----------------------------------------------------
        # MOST COMMON EXTENSION
        # -----------------------------------------------------

        if extensions:

            (
                most_common_extension,
                most_common_count
            ) = extensions.most_common(1)[0]

        else:

            most_common_extension = ""
            most_common_count = 0

        # -----------------------------------------------------
        # FINAL FEATURE DICTIONARY
        # -----------------------------------------------------

        features = {

            # ---------------------------------------------
            # Event counts
            # ---------------------------------------------

            "files_created":
                created,

            "files_modified":
                modified,

            "files_deleted":
                deleted,

            "files_renamed":
                renamed,

            # ---------------------------------------------
            # Activity rates
            # ---------------------------------------------

            "events_per_second":
                events_per_second,

            "creations_per_second":
                creations_per_second,

            "modifications_per_second":
                modifications_per_second,

            "deletions_per_second":
                deletions_per_second,

            "renames_per_second":
                renames_per_second,

            # ---------------------------------------------
            # File diversity
            # ---------------------------------------------

            "unique_files_affected":
                self._get_unique_files(),

            "unique_extensions":
                len(extensions),

            # ---------------------------------------------
            # Behavioral ratios
            # ---------------------------------------------

            "modification_to_creation_ratio":
                modification_to_creation_ratio,

            "deletion_to_creation_ratio":
                deletion_to_creation_ratio,

            "rename_to_creation_ratio":
                rename_to_creation_ratio,

            "destructive_activity_ratio":
                destructive_activity_ratio,

            # ---------------------------------------------
            # File statistics
            # ---------------------------------------------

            "total_observed_size":
                statistics["total_observed_size"],

            "average_file_size":
                statistics["average_file_size"],

            "maximum_file_size":
                statistics["maximum_file_size"],

            # ---------------------------------------------
            # Entropy
            # ---------------------------------------------

            "average_entropy":
                statistics["average_entropy"],

            "maximum_entropy":
                statistics["maximum_entropy"],

            # ---------------------------------------------
            # Extension statistics
            # ---------------------------------------------

            "most_common_extension":
                most_common_extension,

            "most_common_extension_count":
                most_common_count,

            # ---------------------------------------------
            # Event diversity
            # ---------------------------------------------

            "event_type_count":
                len({
                    event["event_type"]
                    for event in self.events
                }),
        }

        return features


# =============================================================
# CONVENIENCE FUNCTION
# =============================================================

def extract_file_features(
    events: List[Dict[str, Any]],
    window_seconds: float = 30.0
) -> Dict[str, Any]:
    """
    Convenience function for extracting file features.

    Parameters
    ----------
    events : list
        Watchdog event dictionaries.

    window_seconds : float
        Duration of the behavioral window.

    Returns
    -------
    dict
        Extracted file behavioral features.
    """

    extractor = FileFeatureExtractor()

    extractor.add_events(events)

    return extractor.extract_features(
        window_seconds=window_seconds
    )


# =============================================================
# TEST
# =============================================================

if __name__ == "__main__":

    import time

    print("=" * 70)
    print("FILE FEATURE EXTRACTION TEST")
    print("=" * 70)

    now = time.time()

    # ---------------------------------------------------------
    # Synthetic Watchdog events
    # ---------------------------------------------------------

    test_events = [

        {
            "event_type": "CREATED",
            "file_path": "test_folder/document.txt",
            "timestamp": now,
        },

        {
            "event_type": "MODIFIED",
            "file_path": "test_folder/document.txt",
            "timestamp": now + 1,
        },

        {
            "event_type": "CREATED",
            "file_path": "test_folder/image.jpg",
            "timestamp": now + 2,
        },

        {
            "event_type": "MODIFIED",
            "file_path": "test_folder/image.jpg",
            "timestamp": now + 3,
        },

        {
            "event_type": "DELETED",
            "file_path": "test_folder/old.txt",
            "timestamp": now + 4,
        },

        {
            "event_type": "MOVED",
            "file_path": "test_folder/document.txt",
            "timestamp": now + 5,
        },
    ]

    print("\n[1] Synthetic Watchdog events created")
    print(
        f"Events: {len(test_events)}"
    )

    # ---------------------------------------------------------
    # Create extractor
    # ---------------------------------------------------------

    extractor = FileFeatureExtractor()

    print("\n[2] FileFeatureExtractor initialized")

    # ---------------------------------------------------------
    # Add events
    # ---------------------------------------------------------

    extractor.add_events(
        test_events
    )

    print("[3] Watchdog events added")

    # ---------------------------------------------------------
    # Extract features
    # ---------------------------------------------------------

    window_seconds = 30.0

    features = extractor.extract_features(
        window_seconds=window_seconds
    )

    print("\n[4] File behavioral features extracted")

    # ---------------------------------------------------------
    # Display features
    # ---------------------------------------------------------

    print("\n## FILE BEHAVIORAL FEATURES\n")

    for name, value in features.items():

        print(
            f"{name:40}: {value}"
        )

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    print("\n## VALIDATION")

    expected_events = 6

    if len(extractor.events) == expected_events:
        print(
            "✓ All synthetic events were recorded."
        )
    else:
        print(
            "✗ Event count mismatch."
        )

    expected_event_rate = (
        expected_events / window_seconds
    )

    if abs(
        features["events_per_second"]
        - expected_event_rate
    ) < 0.000001:

        print(
            "✓ Event rate correctly uses "
            "the 30-second window."
        )

    else:

        print(
            "✗ Event rate calculation incorrect."
        )

    if (
        features["files_created"] == 2
        and
        features["files_modified"] == 2
        and
        features["files_deleted"] == 1
        and
        features["files_renamed"] == 1
    ):

        print(
            "✓ Event-type counts are correct."
        )

    else:

        print(
            "✗ Event-type counts are incorrect."
        )

    print(
        "\nExpected event rate for 6 events / "
        "30 seconds:"
    )

    print(
        f"6 / 30 = {expected_event_rate}"
    )

    print("\n" + "=" * 70)
    print(
        "FILE FEATURE EXTRACTION TEST COMPLETE"
    )
    print("=" * 70)