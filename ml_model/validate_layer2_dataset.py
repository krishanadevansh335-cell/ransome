"""
Layer 2 Dataset Validator
=========================

Validates the source-aware raw Layer 2 dataset.

Dataset structure:

    sample_id
    label
    scenario_name
    source
    + 33 Layer-2 features

Total columns:

    4 metadata/target columns
    +
    33 runtime features
    =
    37 columns

This script does NOT train a model.
"""

from __future__ import annotations

import argparse
import math
from pathlib import Path

import pandas as pd

from ml_model.feature_extraction.feature_schema import (
    FEATURE_NAMES,
)


# ================================================================
# DATASET SCHEMA
# ================================================================

METADATA_COLUMNS = [
    "sample_id",
    "label",
    "scenario_name",
    "source",
]

EXPECTED_COLUMNS = (
    METADATA_COLUMNS
    + list(FEATURE_NAMES)
)


# ================================================================
# VALIDATION
# ================================================================

def validate_dataset(
    csv_path: Path,
) -> bool:

    print()
    print("=" * 70)
    print("LAYER 2 SOURCE-AWARE DATASET VALIDATION")
    print("=" * 70)

    # ------------------------------------------------------------
    # File existence
    # ------------------------------------------------------------

    if not csv_path.exists():

        print(
            f"✗ Dataset does not exist:\n"
            f"{csv_path}"
        )

        return False

    # ------------------------------------------------------------
    # Read CSV
    #
    # keep_default_na=False preserves "" as a real categorical
    # value for most_common_extension.
    # ------------------------------------------------------------

    df = pd.read_csv(
        csv_path,
        keep_default_na=False,
    )

    success = True

    # ------------------------------------------------------------
    # Basic information
    # ------------------------------------------------------------

    print(
        f"Dataset : {csv_path}"
    )

    print(
        f"Rows    : {len(df)}"
    )

    print(
        f"Columns : {len(df.columns)}"
    )

    # ============================================================
    # SCHEMA
    # ============================================================

    print()
    print("SCHEMA")

    actual_columns = list(
        df.columns
    )

    if actual_columns != EXPECTED_COLUMNS:

        print(
            "✗ Column order/schema mismatch."
        )

        print(
            f"Expected columns: "
            f"{len(EXPECTED_COLUMNS)}"
        )

        print(
            f"Actual columns: "
            f"{len(actual_columns)}"
        )

        print()
        print("Expected:")
        print(EXPECTED_COLUMNS)

        print()
        print("Actual:")
        print(actual_columns)

        success = False

    else:

        print(
            "✓ 37-column schema is correct."
        )

        print(
            "✓ Exactly 33 Layer-2 feature columns present."
        )

    # ============================================================
    # FEATURE COUNT
    # ============================================================

    feature_columns = [
        feature
        for feature in FEATURE_NAMES
        if feature in df.columns
    ]

    print(
        f"Feature columns found: "
        f"{len(feature_columns)} / 33"
    )

    if len(feature_columns) != 33:

        print(
            "✗ Incorrect number of feature columns."
        )

        success = False

    # ============================================================
    # LABEL VALIDATION
    # ============================================================

    print()
    print("CLASS DISTRIBUTION")

    if "label" not in df.columns:

        print(
            "✗ label column missing."
        )

        success = False

    else:

        label_counts = (
            df["label"]
            .value_counts()
            .sort_index()
        )

        for label, count in label_counts.items():

            print(
                f"  Label {label}: {count}"
            )

        invalid_labels = (
            set(df["label"].unique())
            - {0, 1}
        )

        if invalid_labels:

            print(
                f"✗ Invalid labels detected: "
                f"{invalid_labels}"
            )

            success = False

        else:

            print(
                "✓ Labels contain only 0 and 1."
            )

    # ============================================================
    # SAMPLE IDS
    # ============================================================

    print()
    print("SAMPLE IDs")

    if "sample_id" in df.columns:

        duplicate_ids = int(
            df["sample_id"]
            .duplicated()
            .sum()
        )

        print(
            f"Duplicate sample IDs: "
            f"{duplicate_ids}"
        )

        if duplicate_ids:

            print(
                "✗ Duplicate sample IDs detected."
            )

            success = False

        else:

            print(
                "✓ Sample IDs are unique."
            )

    # ============================================================
    # SCENARIO VALIDATION
    # ============================================================

    print()
    print("SCENARIOS")

    if "scenario_name" in df.columns:

        empty_scenarios = int(
            (
                df["scenario_name"]
                .astype(str)
                .str.strip()
                == ""
            ).sum()
        )

        print(
            f"Unique scenarios: "
            f"{df['scenario_name'].nunique()}"
        )

        print(
            f"Empty scenario names: "
            f"{empty_scenarios}"
        )

        if empty_scenarios:

            print(
                "✗ Empty scenario names detected."
            )

            success = False

        else:

            print(
                "✓ Scenario names are valid."
            )

    # ============================================================
    # SOURCE VALIDATION
    # ============================================================

    print()
    print("SOURCE / PROVENANCE")

    if "source" not in df.columns:

        print(
            "✗ source column missing."
        )

        success = False

    else:

        empty_sources = int(
            (
                df["source"]
                .astype(str)
                .str.strip()
                == ""
            ).sum()
        )

        print(
            f"Unique sources: "
            f"{df['source'].nunique()}"
        )

        print(
            f"Empty source values: "
            f"{empty_sources}"
        )

        if empty_sources:

            print(
                "✗ Empty source values detected."
            )

            success = False

        else:

            print(
                "✓ Source values are present."
            )

        print()
        print("Source distribution:")

        source_counts = (
            df["source"]
            .value_counts()
        )

        for source, count in (
            source_counts.items()
        ):

            print(
                f"  {source}: {count}"
            )

    # ============================================================
    # LABEL × SOURCE
    # ============================================================

    if (
        "label" in df.columns
        and "source" in df.columns
    ):

        print()
        print("LABEL × SOURCE")

        grouped = (
            df.groupby(
                [
                    "label",
                    "source",
                ]
            )
            .size()
        )

        for (
            label,
            source,
        ), count in grouped.items():

            print(
                f"  Label {label} | "
                f"{source}: {count}"
            )

    # ============================================================
    # SOURCE × SCENARIO
    # ============================================================

    if (
        "source" in df.columns
        and "scenario_name" in df.columns
    ):

        print()
        print("SOURCE × SCENARIO")

        grouped = (
            df.groupby(
                [
                    "source",
                    "scenario_name",
                ]
            )
            .size()
        )

        for (
            source,
            scenario,
        ), count in grouped.items():

            print(
                f"  {source} | "
                f"{scenario}: {count}"
            )

    # ============================================================
    # MISSING VALUES
    # ============================================================

    print()
    print("MISSING VALUES")

    missing_values = {}

    for column in EXPECTED_COLUMNS:

        if column not in df.columns:

            continue

        count = int(
            df[column]
            .isna()
            .sum()
        )

        if count:

            missing_values[
                column
            ] = count

    if missing_values:

        for column, count in (
            missing_values.items()
        ):

            print(
                f"  {column}: {count}"
            )

        print(
            "✗ NaN/missing values detected."
        )

        success = False

    else:

        print(
            "✓ No NaN/missing values."
        )

    # ============================================================
    # DUPLICATE ROWS
    # ============================================================

    print()
    print("DUPLICATES")

    duplicate_rows = int(
        df.duplicated().sum()
    )

    print(
        f"Duplicate rows: "
        f"{duplicate_rows}"
    )

    if duplicate_rows:

        print(
            "⚠ Duplicate rows found."
        )

    else:

        print(
            "✓ No duplicate rows."
        )

    # ============================================================
    # NUMERIC FEATURE VALIDATION
    # ============================================================

    print()
    print("NUMERIC FEATURE CHECK")

    numeric_features = [
        feature
        for feature in FEATURE_NAMES
        if feature != "most_common_extension"
    ]

    for feature in numeric_features:

        values = pd.to_numeric(
            df[feature],
            errors="coerce",
        )

        invalid = int(
            values.isna().sum()
        )

        if invalid:

            print(
                f"✗ {feature}: "
                f"{invalid} non-numeric values"
            )

            success = False

            continue

        infinite = int(
            values.apply(
                lambda value:
                not math.isfinite(
                    float(value)
                )
            ).sum()
        )

        if infinite:

            print(
                f"✗ {feature}: "
                f"{infinite} infinite values"
            )

            success = False

    print(
        "✓ Numeric feature scan complete."
    )

    # ============================================================
    # ENTROPY
    # ============================================================

    print()
    print("ENTROPY")

    for feature in (
        "average_entropy",
        "maximum_entropy",
    ):

        values = pd.to_numeric(
            df[feature],
            errors="coerce",
        )

        invalid = int(
            (
                (values < 0)
                | (values > 8)
            ).sum()
        )

        print(
            f"{feature}: "
            f"min={values.min():.4f}, "
            f"max={values.max():.4f}"
        )

        if invalid:

            print(
                f"✗ {feature} contains "
                f"{invalid} invalid values."
            )

            success = False

        else:

            print(
                f"✓ {feature} within 0–8."
            )

    # ============================================================
    # CATEGORICAL EXTENSION
    # ============================================================

    print()
    print("MOST COMMON EXTENSION")

    extension_counts = (
        df["most_common_extension"]
        .astype(str)
        .value_counts()
    )

    print(
        f"Unique extension values: "
        f"{len(extension_counts)}"
    )

    for extension, count in (
        extension_counts
        .head(20)
        .items()
    ):

        display_extension = (
            "<EMPTY>"
            if extension == ""
            else extension
        )

        print(
            f"  {display_extension}: "
            f"{count}"
        )

    print(
        "✓ Empty extension values are treated "
        "as valid categorical values."
    )

    # ============================================================
    # SCENARIO DISTRIBUTION
    # ============================================================

    print()
    print("SCENARIO DISTRIBUTION")

    scenario_counts = (
        df["scenario_name"]
        .value_counts()
    )

    for scenario, count in (
        scenario_counts.items()
    ):

        print(
            f"  {scenario}: {count}"
        )

    # ============================================================
    # LABEL × SCENARIO
    # ============================================================

    print()
    print("LABEL × SCENARIO")

    grouped = (
        df.groupby(
            [
                "label",
                "scenario_name",
            ]
        )
        .size()
    )

    for (
        label,
        scenario,
    ), count in grouped.items():

        print(
            f"  Label {label} | "
            f"{scenario}: {count}"
        )

    # ============================================================
    # CONSTANT FEATURES
    # ============================================================

    print()
    print("CONSTANT FEATURES")

    constant_features = []

    for feature in FEATURE_NAMES:

        unique_count = (
            df[feature]
            .nunique(
                dropna=False
            )
        )

        if unique_count <= 1:

            constant_features.append(
                feature
            )

    if constant_features:

        print(
            "⚠ Constant features found:"
        )

        for feature in (
            constant_features
        ):

            print(
                f"  {feature}"
            )

    else:

        print(
            "✓ No constant features."
        )

    # ============================================================
    # FEATURE STATISTICS
    # ============================================================

    print()
    print("FEATURE STATISTICS")

    for feature in numeric_features:

        values = pd.to_numeric(
            df[feature],
            errors="coerce",
        )

        print(
            f"{feature:35s} "
            f"min={values.min():12.4f} "
            f"max={values.max():12.4f} "
            f"mean={values.mean():12.4f}"
        )

    # ============================================================
    # FINAL RESULT
    # ============================================================

    print()
    print("=" * 70)

    if success:

        print(
            "✓ DATASET VALIDATION PASSED"
        )

    else:

        print(
            "✗ DATASET VALIDATION FAILED"
        )

    print("=" * 70)

    return success


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    parser = argparse.ArgumentParser(
        description=(
            "Validate the source-aware "
            "Layer-2 33-feature dataset."
        )
    )

    parser.add_argument(
        "--input",
        default=(
            "ml_model/processed/"
            "X_train_33.csv"
        ),
        help="Dataset CSV path.",
    )

    args = parser.parse_args()

    success = validate_dataset(
        Path(args.input)
    )

    raise SystemExit(
        0 if success else 1
    )


if __name__ == "__main__":
    main()