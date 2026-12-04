"""
Layer 2 Feature Storage

Stores completed Layer 2 behavioral windows
as JSONL and CSV records.

This module does NOT make predictions.

It only persists the output of:

Watchdog
    ↓
Behavioral Window
    ↓
Feature Extraction
    ↓
33-feature vector
    ↓
JSONL / CSV
"""

import csv
import json
from pathlib import Path
from typing import Dict, Any, List


# ============================================================
# STORAGE DIRECTORIES
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

LAYER2_DATA_DIR = (
    BASE_DIR / "data" / "layer2"
)

JSONL_FILE = (
    LAYER2_DATA_DIR / "layer2_features.jsonl"
)

CSV_FILE = (
    LAYER2_DATA_DIR / "layer2_features.csv"
)


# ============================================================
# FEATURE SCHEMA
# ============================================================

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES


# ============================================================
# DIRECTORY INITIALIZATION
# ============================================================

def initialize_storage() -> None:
    """
    Create the Layer 2 storage directory if it does not exist.
    """

    LAYER2_DATA_DIR.mkdir(
        parents=True,
        exist_ok=True
    )


# ============================================================
# JSONL STORAGE
# ============================================================

def save_jsonl(
    result: Dict[str, Any]
) -> None:
    """
    Append one completed Layer 2 window to JSONL storage.

    Each line represents exactly one behavioral window.
    """

    initialize_storage()

    record = {
        "window_start": result.get(
            "window_start"
        ),

        "window_end": result.get(
            "window_end"
        ),

        "window_duration": result.get(
            "window_duration"
        ),

        "events_observed": result.get(
            "events_observed",
            result.get("event_count", 0)
        ),

        "feature_count": result.get(
            "feature_count",
            len(result.get("vector", []))
        ),

        "features": result.get(
            "features",
            {}
        ),

        "feature_vector": result.get(
            "vector",
            []
        ),
    }

    with JSONL_FILE.open(
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            json.dumps(
                record,
                ensure_ascii=False
            )
        )

        file.write("\n")


# ============================================================
# CSV STORAGE
# ============================================================

def save_csv(
    result: Dict[str, Any]
) -> None:
    """
    Append one completed Layer 2 window to CSV storage.

    The CSV contains:

    Metadata columns
    +
    exactly 33 feature columns
    """

    initialize_storage()

    file_exists = CSV_FILE.exists()

    fieldnames = [
        "window_start",
        "window_end",
        "window_duration",
        "events_observed",
        "feature_count",
    ] + FEATURE_NAMES

    features = result.get(
        "features",
        {}
    )

    vector = result.get(
        "vector",
        []
    )

    # --------------------------------------------------------
    # Safety check
    # --------------------------------------------------------

    if len(vector) != len(FEATURE_NAMES):

        raise ValueError(
            "Feature vector length does not match "
            f"schema. Expected {len(FEATURE_NAMES)}, "
            f"got {len(vector)}."
        )

    # --------------------------------------------------------
    # Build row
    # --------------------------------------------------------

    row = {
        "window_start":
            result.get("window_start"),

        "window_end":
            result.get("window_end"),

        "window_duration":
            result.get("window_duration"),

        "events_observed":
            result.get(
                "events_observed",
                result.get("event_count", 0)
            ),

        "feature_count":
            len(vector),
    }

    # --------------------------------------------------------
    # Add features using schema order
    # --------------------------------------------------------

    for feature_name, value in zip(
        FEATURE_NAMES,
        vector
    ):

        row[feature_name] = value

    # --------------------------------------------------------
    # Write CSV
    # --------------------------------------------------------

    with CSV_FILE.open(
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        if not file_exists:

            writer.writeheader()

        writer.writerow(row)


# ============================================================
# SAVE BOTH FORMATS
# ============================================================

def save_layer2_result(
    result: Dict[str, Any]
) -> None:
    """
    Save one completed Layer 2 result to both:

    1. JSONL
    2. CSV
    """

    save_jsonl(result)

    save_csv(result)


# ============================================================
# TEST
# ============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 2 FEATURE STORAGE TEST")
    print("=" * 70)

    initialize_storage()

    print("\n[1] Storage initialized")

    print(
        f"JSONL : {JSONL_FILE}"
    )

    print(
        f"CSV   : {CSV_FILE}"
    )

    # --------------------------------------------------------
    # Create synthetic 33-feature vector
    # --------------------------------------------------------

    test_vector: List[Any] = [
        2,                  # files_created
        2,                  # files_modified
        1,                  # files_deleted
        1,                  # files_renamed
        0.2,                # events_per_second
        0.0666666667,       # creations_per_second
        0.0666666667,       # modifications_per_second
        0.0333333333,       # deletions_per_second
        0.0333333333,       # renames_per_second
        3,                  # unique_files_affected
        2,                  # unique_extensions
        1.0,                # modification_to_creation_ratio
        0.5,                # deletion_to_creation_ratio
        0.5,                # rename_to_creation_ratio
        0.3333333333,       # destructive_activity_ratio
        0,                  # total_observed_size
        0.0,                # average_file_size
        0,                  # maximum_file_size
        0.0,                # average_entropy
        0.0,                # maximum_entropy
        ".txt",             # most_common_extension
        4,                  # most_common_extension_count
        4,                  # event_type_count
        340,                # process_count
        339,                # accessible_process_count
        0,                  # new_process_count
        0,                  # terminated_process_count
        335,                # running_process_count
        0,                  # sleeping_process_count
        21.3,               # cpu_usage_percent
        81.6,               # memory_usage_percent
        13695623168,        # memory_used_bytes
        3087867904,         # memory_available_bytes
    ]

    test_result = {

        "window_start": 1000.0,

        "window_end": 1030.0,

        "window_duration": 30.0,

        "events_observed": 6,

        "feature_count": 33,

        "features": dict(
            zip(
                FEATURE_NAMES,
                test_vector
            )
        ),

        "vector": test_vector,
    }

    print("\n[2] Test vector created")

    print(
        f"Feature count: {len(test_vector)}"
    )

    # --------------------------------------------------------
    # Save
    # --------------------------------------------------------

    save_layer2_result(
        test_result
    )

    print(
        "\n[3] Layer 2 result saved"
    )

    # --------------------------------------------------------
    # Verify files
    # --------------------------------------------------------

    print("\n[4] Storage validation")

    if JSONL_FILE.exists():

        print(
            "✓ JSONL file exists"
        )

    else:

        print(
            "✗ JSONL file missing"
        )

    if CSV_FILE.exists():

        print(
            "✓ CSV file exists"
        )

    else:

        print(
            "✗ CSV file missing"
        )

    # --------------------------------------------------------
    # Validate feature count
    # --------------------------------------------------------

    if len(FEATURE_NAMES) == 33:

        print(
            "✓ Schema contains exactly 33 features"
        )

    else:

        print(
            "✗ Schema feature count is incorrect"
        )

    print("\n" + "=" * 70)
    print(
        "LAYER 2 FEATURE STORAGE TEST COMPLETE"
    )
    print("=" * 70)