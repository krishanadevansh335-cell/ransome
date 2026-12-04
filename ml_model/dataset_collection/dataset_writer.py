"""
Dataset writer for Layer 2 behavioral feature collection.

Each record contains:

Metadata:
    sample_id
    label
    scenario_name
    window_start
    window_end
    duration_seconds
    event_count

Followed by the exact 33 Layer 2 feature names.
"""

from __future__ import annotations

import csv
import math
from pathlib import Path
from typing import Any, Dict, List, Sequence

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES


METADATA_COLUMNS = [
    "sample_id",
    "label",
    "scenario_name",
    "window_start",
    "window_end",
    "duration_seconds",
    "event_count",
]


class DatasetWriter:
    """
    Writes validated Layer 2 behavioral samples to CSV.

    The writer intentionally does NOT overwrite an existing dataset.
    """

    def __init__(self, output_csv: str | Path) -> None:
        self.output_csv = Path(output_csv)

        self.output_csv.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.header = METADATA_COLUMNS + list(FEATURE_NAMES)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def write_sample(
        self,
        sample_id: str,
        label: int,
        scenario_name: str,
        window_start: float,
        window_end: float,
        duration_seconds: float,
        event_count: int,
        features: Dict[str, Any],
        vector: Sequence[Any],
    ) -> None:
        """
        Validate and append one sample to the dataset.
        """

        self._validate_metadata(
            sample_id=sample_id,
            label=label,
            scenario_name=scenario_name,
            duration_seconds=duration_seconds,
            event_count=event_count,
        )

        self._validate_features(features, vector)

        row = [
            sample_id,
            label,
            scenario_name,
            window_start,
            window_end,
            duration_seconds,
            event_count,
        ]

        row.extend(vector)

        file_exists = self.output_csv.exists()

        with self.output_csv.open(
            "a",
            newline="",
            encoding="utf-8",
        ) as csv_file:

            writer = csv.writer(csv_file)

            if not file_exists:
                writer.writerow(self.header)

            writer.writerow(row)

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_metadata(
        sample_id: str,
        label: int,
        scenario_name: str,
        duration_seconds: float,
        event_count: int,
    ) -> None:

        if not sample_id:
            raise ValueError("sample_id cannot be empty.")

        if label not in (0, 1):
            raise ValueError(
                f"label must be 0 or 1. Received: {label}"
            )

        if not scenario_name:
            raise ValueError(
                "scenario_name cannot be empty."
            )

        if not math.isfinite(float(duration_seconds)):
            raise ValueError(
                "duration_seconds must be finite."
            )

        if duration_seconds <= 0:
            raise ValueError(
                "duration_seconds must be greater than zero."
            )

        if int(event_count) < 0:
            raise ValueError(
                "event_count cannot be negative."
            )

    @staticmethod
    def _validate_features(
        features: Dict[str, Any],
        vector: Sequence[Any],
    ) -> None:

        expected_count = len(FEATURE_NAMES)

        # --------------------------------------------------------------
        # Feature dictionary validation
        # --------------------------------------------------------------

        if set(features.keys()) != set(FEATURE_NAMES):
            missing = [
                name
                for name in FEATURE_NAMES
                if name not in features
            ]

            unexpected = [
                name
                for name in features
                if name not in FEATURE_NAMES
            ]

            raise ValueError(
                "Feature dictionary does not match FEATURE_NAMES.\n"
                f"Missing: {missing}\n"
                f"Unexpected: {unexpected}"
            )

        # --------------------------------------------------------------
        # Vector length
        # --------------------------------------------------------------

        if len(vector) != expected_count:
            raise ValueError(
                f"Expected {expected_count} features, "
                f"received {len(vector)}."
            )

        # --------------------------------------------------------------
        # Verify exact ordering
        # --------------------------------------------------------------

        for index, feature_name in enumerate(FEATURE_NAMES):
            expected_value = features[feature_name]
            actual_value = vector[index]

            if isinstance(expected_value, float):
                if not math.isfinite(expected_value):
                    raise ValueError(
                        f"Feature '{feature_name}' is not finite."
                    )

            if isinstance(actual_value, float):
                if not math.isfinite(actual_value):
                    raise ValueError(
                        f"Vector feature '{feature_name}' "
                        "is not finite."
                    )

        # --------------------------------------------------------------
        # Entropy sanity checks
        # --------------------------------------------------------------

        entropy_features = [
            "average_entropy",
            "maximum_entropy",
        ]

        for feature_name in entropy_features:

            if feature_name in features:

                value = float(features[feature_name])

                if value < 0.0 or value > 8.0:
                    raise ValueError(
                        f"{feature_name} must be between "
                        f"0 and 8. Received {value}."
                    )

        # --------------------------------------------------------------
        # Extension type
        # --------------------------------------------------------------

        if "most_common_extension" in features:

            extension = features["most_common_extension"]

            if not isinstance(extension, str):
                raise ValueError(
                    "most_common_extension must be a string."
                )