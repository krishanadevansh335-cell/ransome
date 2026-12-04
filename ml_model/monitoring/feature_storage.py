"""
Layer 2 Feature Storage

Stores completed Layer 2 behavioral windows as:

1. JSONL - one complete structured record per behavioral window
2. CSV   - one row per behavioral window for ML/training

This module does NOT:
- monitor files
- extract features
- make predictions

It only stores already-extracted Layer 2 features.
"""

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List


class FeatureStorage:
    """
    Store Layer 2 behavioral feature vectors in JSONL and CSV format.
    """

    def __init__(
        self,
        output_directory: str = "monitoring/logs/feature_vectors"
    ):
        self.output_directory = Path(output_directory)

        # Create directory automatically.
        self.output_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.jsonl_path = (
            self.output_directory /
            "layer2_features.jsonl"
        )

        self.csv_path = (
            self.output_directory /
            "layer2_features.csv"
        )

    # ---------------------------------------------------------
    # JSONL STORAGE
    # ---------------------------------------------------------

    def save_json(
        self,
        features: Dict[str, Any],
        vector: List[Any],
        window_duration: float,
        events_observed: int
    ) -> None:
        """
        Append one Layer 2 feature window to JSONL.
        """

        record = {
            "timestamp": datetime.now().isoformat(
                timespec="milliseconds"
            ),

            "window_duration": float(
                window_duration
            ),

            "events_observed": int(
                events_observed
            ),

            "feature_count": len(vector),

            "features": features,

            "vector": vector,
        }

        with self.jsonl_path.open(
            "a",
            encoding="utf-8"
        ) as file:

            json.dump(
                record,
                file,
                ensure_ascii=False
            )

            file.write("\n")

    # ---------------------------------------------------------
    # CSV STORAGE
    # ---------------------------------------------------------

    def save_csv(
        self,
        features: Dict[str, Any],
        vector: List[Any],
        window_duration: float,
        events_observed: int,
        feature_names: List[str]
    ) -> None:
        """
        Append one Layer 2 feature window to CSV.

        The feature columns follow feature_schema.py exactly.
        """

        expected_count = len(feature_names)

        if len(vector) != expected_count:
            raise ValueError(
                f"Feature vector contains {len(vector)} values, "
                f"but schema requires {expected_count}."
            )

        file_exists = self.csv_path.exists()

        row = {
            "timestamp": datetime.now().isoformat(
                timespec="milliseconds"
            ),

            "window_duration": float(
                window_duration
            ),

            "events_observed": int(
                events_observed
            ),

            "feature_count": len(vector),
        }

        # Add features according to schema order.
        for name, value in zip(
            feature_names,
            vector
        ):
            row[name] = value

        with self.csv_path.open(
            "a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "timestamp",
                    "window_duration",
                    "events_observed",
                    "feature_count",
                    *feature_names,
                ]
            )

            # Write header only once.
            if not file_exists:
                writer.writeheader()

            writer.writerow(row)

    # ---------------------------------------------------------
    # SAVE BOTH
    # ---------------------------------------------------------

    def save_window(
        self,
        features: Dict[str, Any],
        vector: List[Any],
        window_duration: float,
        events_observed: int,
        feature_names: List[str]
    ) -> None:
        """
        Save one completed Layer 2 behavioral window
        to both JSONL and CSV.
        """

        expected_count = len(feature_names)

        if len(vector) != expected_count:
            raise ValueError(
                f"Invalid feature vector length: "
                f"{len(vector)}. "
                f"Expected: {expected_count}."
            )

        # Save JSONL.
        self.save_json(
            features=features,
            vector=vector,
            window_duration=window_duration,
            events_observed=events_observed,
        )

        # Save CSV.
        self.save_csv(
            features=features,
            vector=vector,
            window_duration=window_duration,
            events_observed=events_observed,
            feature_names=feature_names,
        )

    # ---------------------------------------------------------
    # TEST
    # ---------------------------------------------------------

    def get_paths(self):
        """
        Return storage paths.
        """

        return {
            "jsonl": str(self.jsonl_path),
            "csv": str(self.csv_path),
        }


# =============================================================
# TEST
# =============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 2 FEATURE STORAGE TEST")
    print("=" * 70)

    # Import the actual schema.
    from ml_model.feature_extraction.feature_schema import (
        FEATURE_NAMES
    )

    print("\n[1] Feature schema loaded")
    print(
        f"Feature count: {len(FEATURE_NAMES)}"
    )

    # Create storage.
    storage = FeatureStorage()

    print("\n[2] Feature storage initialized")

    print(
        f"JSONL: {storage.jsonl_path}"
    )

    print(
        f"CSV  : {storage.csv_path}"
    )

    # ---------------------------------------------------------
    # Synthetic 33-feature vector
    # ---------------------------------------------------------

    test_vector = [
        2,                  # files_created
        2,                  # files_modified
        1,                  # files_deleted
        1,                  # files_renamed
        0.2,                # events_per_second
        0.0667,             # creations_per_second
        0.0667,             # modifications_per_second
        0.0333,             # deletions_per_second
        0.0333,             # renames_per_second
        3,                  # unique_files_affected
        2,                  # unique_extensions
        1.0,                # modification_to_creation_ratio
        0.5,                # deletion_to_creation_ratio
        0.5,                # rename_to_creation_ratio
        0.3333,             # destructive_activity_ratio
        0,                  # total_observed_size
        0.0,                # average_file_size
        0,                  # maximum_file_size
        0.0,                # average_entropy
        0.0,                # maximum_entropy
        ".txt",             # most_common_extension
        4,                  # most_common_extension_count
        4,                  # event_type_count
        343,                # process_count
        343,                # accessible_process_count
        0,                  # new_process_count
        0,                  # terminated_process_count
        340,                # running_process_count
        0,                  # sleeping_process_count
        14.4,               # cpu_usage_percent
        90.2,               # memory_usage_percent
        15000000000,        # memory_used_bytes
        1700000000,         # memory_available_bytes
    ]

    print("\n[3] Synthetic feature vector created")
    print(
        f"Vector length: {len(test_vector)}"
    )

    # Build named feature dictionary.
    test_features = dict(
        zip(
            FEATURE_NAMES,
            test_vector
        )
    )

    # Save.
    print("\n[4] Saving test feature window...")

    storage.save_window(
        features=test_features,
        vector=test_vector,
        window_duration=30,
        events_observed=6,
        feature_names=FEATURE_NAMES,
    )

    print("✓ JSONL record saved")
    print("✓ CSV row saved")

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    print("\n[5] Validation")

    print(
        f"✓ Feature count: {len(test_vector)}"
    )

    print(
        f"✓ JSONL exists: "
        f"{storage.jsonl_path.exists()}"
    )

    print(
        f"✓ CSV exists: "
        f"{storage.csv_path.exists()}"
    )

    print("\nStorage paths:")

    paths = storage.get_paths()

    print(
        f"JSONL: {paths['jsonl']}"
    )

    print(
        f"CSV  : {paths['csv']}"
    )

    print("\n" + "=" * 70)
    print("FEATURE STORAGE TEST COMPLETE")
    print("=" * 70)