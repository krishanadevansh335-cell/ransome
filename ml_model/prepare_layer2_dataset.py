"""
Layer 2 -> Layer 3 Dataset Preparation
=======================================

Prepares the 359-row source-aware Layer 2 dataset.

RAW DATASET
-----------

    sample_id
    label
    scenario_name
    source
    + 33 Layer-2 runtime features

Total raw columns = 37


IMPORTANT
---------

This split is scenario-aware.

The same scenario MUST NOT appear in train,
validation and test simultaneously.

The purpose of this particular split is to ensure
that ransomware-relevant rename behavior is present
during training.

CashCat-inspired:
    cashcat_rename_light  -> TRAIN
    cashcat_rename_heavy  -> VALIDATION

Ransomsim3-inspired:
    all Ransomsim3 scenarios -> TEST

This is still a development/generalization benchmark,
not a real-world final benchmark.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from ml_model.feature_extraction.feature_schema import (
    FEATURE_NAMES,
)


# ================================================================
# PATHS
# ================================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

INPUT_PATH = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "X_train_33.csv"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer2_prepared"
)


# ================================================================
# SCHEMA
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
# CORRECTED SCENARIO SPLIT
# ================================================================

TRAIN_SCENARIOS = {

    # ------------------------------------------------------------
    # Benign internal-controlled
    # ------------------------------------------------------------

    "normal_document_editing",
    "software_development",
    "file_extraction",
    "routine_cleanup",
    "archive_creation",

    # ------------------------------------------------------------
    # Internal ransomware-like
    # ------------------------------------------------------------

    "mass_entropy_transformation",
    "destructive_wipe",
    "burst_creation",

    # ------------------------------------------------------------
    # CashCat-inspired
    #
    # The light rename scenario is deliberately included
    # in training so rename behavior is learnable.
    # ------------------------------------------------------------

    "cashcat_rename_light",
}


VALIDATION_SCENARIOS = {

    # ------------------------------------------------------------
    # Internal unseen scenarios
    # ------------------------------------------------------------

    "bulk_file_copy",
    "mixed_modification_burst",

    # ------------------------------------------------------------
    # CashCat unseen scenario
    # ------------------------------------------------------------

    "cashcat_rename_heavy",
}


TEST_SCENARIOS = {

    # ------------------------------------------------------------
    # Internal benign
    # ------------------------------------------------------------

    "idle_baseline",
    "normal_file_organization",

    # ------------------------------------------------------------
    # Internal ransomware-like unseen scenario
    # ------------------------------------------------------------

    "mass_extension_rename",

    # ------------------------------------------------------------
    # Entire unseen Ransomsim3 source
    # ------------------------------------------------------------

    "ransomsim_file_transform",
    "ransomsim_transform_delete",
    "ransomsim_ransom_note_burst",
}


# ================================================================
# HELPERS
# ================================================================

def fail(message: str) -> None:
    raise RuntimeError(message)


def check_no_overlap(
    train: set[str],
    validation: set[str],
    test: set[str],
) -> None:

    overlaps = {
        "train_validation": train & validation,
        "train_test": train & test,
        "validation_test": validation & test,
    }

    for name, overlap in overlaps.items():

        if overlap:
            fail(
                f"Scenario leakage detected in "
                f"{name}: {sorted(overlap)}"
            )


def validate_schema(
    df: pd.DataFrame,
) -> None:

    actual_columns = list(
        df.columns
    )

    if actual_columns != EXPECTED_COLUMNS:

        fail(
            "Raw dataset schema mismatch.\n\n"
            f"Expected {len(EXPECTED_COLUMNS)} columns:\n"
            f"{EXPECTED_COLUMNS}\n\n"
            f"Received {len(actual_columns)} columns:\n"
            f"{actual_columns}"
        )

    print(
        "✓ Raw dataset schema matches "
        "the 37-column source-aware schema."
    )

    print(
        "✓ Exactly 33 Layer-2 runtime features present."
    )


def print_split_summary(
    name: str,
    df: pd.DataFrame,
) -> None:

    print()
    print(
        f"========== {name.upper()} =========="
    )

    print(
        f"Rows: {len(df)}"
    )

    print()
    print("Labels:")

    print(
        df["label"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print("Sources:")

    print(
        df["source"]
        .value_counts()
        .to_string()
    )

    print()
    print("Scenarios:")

    print(
        df["scenario_name"]
        .value_counts()
        .to_string()
    )


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    print("=" * 70)
    print(
        "LAYER 2 SOURCE-AWARE DATASET PREPARATION"
    )
    print("=" * 70)

    # ------------------------------------------------------------
    # Input
    # ------------------------------------------------------------

    if not INPUT_PATH.exists():

        fail(
            f"Input dataset does not exist:\n"
            f"{INPUT_PATH}"
        )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # ------------------------------------------------------------
    # Load
    # ------------------------------------------------------------

    df = pd.read_csv(
        INPUT_PATH,
        keep_default_na=False,
    )

    print(
        f"Input dataset: {INPUT_PATH}"
    )

    print(
        f"Input shape: {df.shape}"
    )

    # ------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------

    validate_schema(
        df
    )

    # ------------------------------------------------------------
    # Labels
    # ------------------------------------------------------------

    invalid_labels = (
        set(df["label"].unique())
        - {0, 1}
    )

    if invalid_labels:

        fail(
            f"Invalid labels detected: "
            f"{sorted(invalid_labels)}"
        )

    print(
        "✓ Labels contain only 0 and 1."
    )

    # ------------------------------------------------------------
    # IDs
    # ------------------------------------------------------------

    duplicate_ids = int(
        df["sample_id"]
        .duplicated()
        .sum()
    )

    if duplicate_ids:

        fail(
            f"Duplicate sample IDs detected: "
            f"{duplicate_ids}"
        )

    print(
        "✓ Sample IDs are unique."
    )

    # ------------------------------------------------------------
    # Sources
    # ------------------------------------------------------------

    if (
        df["source"]
        .astype(str)
        .str.strip()
        .eq("")
        .any()
    ):

        fail(
            "Empty source value detected."
        )

    print(
        "✓ Source provenance is present."
    )

    print()
    print(
        "Source distribution:"
    )

    print(
        df["source"]
        .value_counts()
        .to_string()
    )

    # ------------------------------------------------------------
    # Scenario sets
    # ------------------------------------------------------------

    actual_scenarios = set(
        df["scenario_name"].unique()
    )

    assigned_scenarios = (
        TRAIN_SCENARIOS
        | VALIDATION_SCENARIOS
        | TEST_SCENARIOS
    )

    missing_assignments = (
        actual_scenarios
        - assigned_scenarios
    )

    if missing_assignments:

        fail(
            "Scenarios found in dataset but not "
            "assigned to a split:\n"
            f"{sorted(missing_assignments)}"
        )

    unused_assignments = (
        assigned_scenarios
        - actual_scenarios
    )

    if unused_assignments:

        fail(
            "Split configuration contains scenarios "
            "not found in the dataset:\n"
            f"{sorted(unused_assignments)}"
        )

    print(
        "✓ All scenarios are assigned to exactly one split."
    )

    # ------------------------------------------------------------
    # Explicit overlap check
    # ------------------------------------------------------------

    check_no_overlap(
        TRAIN_SCENARIOS,
        VALIDATION_SCENARIOS,
        TEST_SCENARIOS,
    )

    print(
        "✓ No scenario appears in more than one split."
    )

    # ------------------------------------------------------------
    # Assign rows
    # ------------------------------------------------------------

    def assign_split(
        scenario_name: str,
    ) -> str:

        if scenario_name in TRAIN_SCENARIOS:
            return "train"

        if scenario_name in VALIDATION_SCENARIOS:
            return "validation"

        if scenario_name in TEST_SCENARIOS:
            return "test"

        raise RuntimeError(
            f"Unassigned scenario: "
            f"{scenario_name}"
        )

    df["dataset_split"] = (
        df["scenario_name"]
        .map(assign_split)
    )

    if df["dataset_split"].isna().any():

        fail(
            "One or more rows have no dataset split."
        )

    print(
        "✓ Scenario-aware split assigned."
    )

    # ------------------------------------------------------------
    # Split DataFrames
    # ------------------------------------------------------------

    train_df = (
        df[
            df["dataset_split"]
            == "train"
        ]
        .copy()
    )

    validation_df = (
        df[
            df["dataset_split"]
            == "validation"
        ]
        .copy()
    )

    test_df = (
        df[
            df["dataset_split"]
            == "test"
        ]
        .copy()
    )

    # ------------------------------------------------------------
    # Source × split
    # ------------------------------------------------------------

    print()
    print(
        "SOURCE × SPLIT"
    )

    source_split = (
        df.groupby(
            [
                "dataset_split",
                "source",
            ]
        )
        .size()
    )

    for (
        split,
        source,
    ), count in source_split.items():

        print(
            f"  {split} | {source}: {count}"
        )

    # ------------------------------------------------------------
    # Print summaries
    # ------------------------------------------------------------

    print_split_summary(
        "train",
        train_df,
    )

    print_split_summary(
        "validation",
        validation_df,
    )

    print_split_summary(
        "test",
        test_df,
    )

    # ============================================================
    # TRAINING FEATURE SANITY CHECK
    # ============================================================

    print()
    print(
        "TRAINING FEATURE VARIANCE CHECK"
    )

    print(
        "This check is performed BEFORE "
        "Layer 3 preprocessing."
    )

    for feature in (
        "files_renamed",
        "renames_per_second",
        "rename_to_creation_ratio",
    ):

        unique_count = (
            train_df[feature]
            .nunique(
                dropna=False
            )
        )

        print(
            f"  {feature}: "
            f"{unique_count} unique training values"
        )

        if unique_count <= 1:

            fail(
                f"{feature} is still constant in "
                "the training split. "
                "Rename behavior was not successfully "
                "introduced into training."
            )

    print(
        "✓ Rename-related features have "
        "training variance."
    )

    # ------------------------------------------------------------
    # Verify sleeping-process feature
    # ------------------------------------------------------------

    sleeping_unique = (
        train_df[
            "sleeping_process_count"
        ]
        .nunique(
            dropna=False
        )
    )

    if sleeping_unique <= 1:

        print(
            "⚠ sleeping_process_count remains "
            "constant in training."
        )

    else:

        print(
            "✓ sleeping_process_count has variance."
        )

    # ============================================================
    # MODEL MATRICES
    # ============================================================

    X_train = train_df[
        FEATURE_NAMES
    ].copy()

    y_train = train_df[
        ["label"]
    ].copy()

    X_validation = validation_df[
        FEATURE_NAMES
    ].copy()

    y_validation = validation_df[
        ["label"]
    ].copy()

    X_test = test_df[
        FEATURE_NAMES
    ].copy()

    y_test = test_df[
        ["label"]
    ].copy()

    # ------------------------------------------------------------
    # Feature ordering
    # ------------------------------------------------------------

    if list(
        X_train.columns
    ) != list(
        FEATURE_NAMES
    ):

        fail(
            "Train feature order does not match FEATURE_NAMES."
        )

    if list(
        X_validation.columns
    ) != list(
        FEATURE_NAMES
    ):

        fail(
            "Validation feature order does not match "
            "FEATURE_NAMES."
        )

    if list(
        X_test.columns
    ) != list(
        FEATURE_NAMES
    ):

        fail(
            "Test feature order does not match FEATURE_NAMES."
        )

    print()
    print(
        "✓ Train/validation/test feature order "
        "matches FEATURE_NAMES."
    )

    # ============================================================
    # SAVE METADATA
    # ============================================================

    train_metadata_path = (
        OUTPUT_DIR
        / "train_metadata.csv"
    )

    validation_metadata_path = (
        OUTPUT_DIR
        / "validation_metadata.csv"
    )

    test_metadata_path = (
        OUTPUT_DIR
        / "test_metadata.csv"
    )

    train_df.to_csv(
        train_metadata_path,
        index=False,
    )

    validation_df.to_csv(
        validation_metadata_path,
        index=False,
    )

    test_df.to_csv(
        test_metadata_path,
        index=False,
    )

    # ============================================================
    # SAVE MODEL MATRICES
    # ============================================================

    X_train_path = (
        OUTPUT_DIR
        / "X_train_33.csv"
    )

    y_train_path = (
        OUTPUT_DIR
        / "y_train_33.csv"
    )

    X_validation_path = (
        OUTPUT_DIR
        / "X_validation_33.csv"
    )

    y_validation_path = (
        OUTPUT_DIR
        / "y_validation_33.csv"
    )

    X_test_path = (
        OUTPUT_DIR
        / "X_test_33.csv"
    )

    y_test_path = (
        OUTPUT_DIR
        / "y_test_33.csv"
    )

    X_train.to_csv(
        X_train_path,
        index=False,
    )

    y_train.to_csv(
        y_train_path,
        index=False,
    )

    X_validation.to_csv(
        X_validation_path,
        index=False,
    )

    y_validation.to_csv(
        y_validation_path,
        index=False,
    )

    X_test.to_csv(
        X_test_path,
        index=False,
    )

    y_test.to_csv(
        y_test_path,
        index=False,
    )

    # ============================================================
    # MANIFEST
    # ============================================================

    source_counts = {
        str(source): int(count)
        for source, count
        in (
            df["source"]
            .value_counts()
            .items()
        )
    }

    source_by_split = {

        split: {
            str(source): int(count)
            for source, count
            in (
                df[
                    df["dataset_split"]
                    == split
                ]["source"]
                .value_counts()
                .items()
            )
        }

        for split in (
            "train",
            "validation",
            "test",
        )
    }

    class_counts = {

        "train": {
            str(label): int(count)
            for label, count
            in (
                train_df["label"]
                .value_counts()
                .items()
            )
        },

        "validation": {
            str(label): int(count)
            for label, count
            in (
                validation_df["label"]
                .value_counts()
                .items()
            )
        },

        "test": {
            str(label): int(count)
            for label, count
            in (
                test_df["label"]
                .value_counts()
                .items()
            )
        },
    }

    manifest = {

        "input_dataset": str(
            INPUT_PATH
        ),

        "feature_count": len(
            FEATURE_NAMES
        ),

        "feature_names": list(
            FEATURE_NAMES
        ),

        "target_column": "label",

        "raw_metadata_columns": [
            "sample_id",
            "label",
            "scenario_name",
            "source",
        ],

        "model_excluded_columns": [
            "sample_id",
            "scenario_name",
            "source",
            "dataset_split",
        ],

        "model_input": (
            "exactly_33_layer2_features"
        ),

        "split_strategy": (
            "scenario_grouped_rename_aware_split"
        ),

        "train_scenarios": sorted(
            TRAIN_SCENARIOS
        ),

        "validation_scenarios": sorted(
            VALIDATION_SCENARIOS
        ),

        "test_scenarios": sorted(
            TEST_SCENARIOS
        ),

        "rows": {
            "total": len(df),
            "train": len(train_df),
            "validation": len(validation_df),
            "test": len(test_df),
        },

        "source_counts": source_counts,

        "source_by_split": source_by_split,

        "class_counts": class_counts,

        "rename_behavior_training": {
            "files_renamed": (
                "present_in_training"
            ),
            "cashcat_training_scenario": (
                "cashcat_rename_light"
            ),
            "cashcat_validation_scenario": (
                "cashcat_rename_heavy"
            ),
        },

        "warning": (
            "Development/generalization benchmark. "
            "CashCat-inspired behavior is partially "
            "seen during training and partially held "
            "out for validation. Ransomsim3-inspired "
            "behavior is held out for final test."
        ),
    }

    manifest_path = (
        OUTPUT_DIR
        / "split_manifest.json"
    )

    with manifest_path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            manifest,
            file,
            indent=4,
        )

    # ============================================================
    # FINAL
    # ============================================================

    print()
    print("=" * 70)
    print(
        "CORRECTED DATASET PREPARATION COMPLETE"
    )
    print("=" * 70)

    print()
    print(
        f"Total rows       : {len(df)}"
    )

    print(
        f"Training rows    : {len(train_df)}"
    )

    print(
        f"Validation rows  : {len(validation_df)}"
    )

    print(
        f"Test rows        : {len(test_df)}"
    )

    print()
    print(
        "Train labels:"
    )

    print(
        train_df[
            "label"
        ]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print(
        "Validation labels:"
    )

    print(
        validation_df[
            "label"
        ]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print(
        "Test labels:"
    )

    print(
        test_df[
            "label"
        ]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print()
    print(
        "Outputs:"
    )

    print(
        f"  {train_metadata_path}"
    )

    print(
        f"  {validation_metadata_path}"
    )

    print(
        f"  {test_metadata_path}"
    )

    print(
        f"  {X_train_path}"
    )

    print(
        f"  {y_train_path}"
    )

    print(
        f"  {X_validation_path}"
    )

    print(
        f"  {y_validation_path}"
    )

    print(
        f"  {X_test_path}"
    )

    print(
        f"  {y_test_path}"
    )

    print(
        f"  {manifest_path}"
    )

    print()
    print(
        "✓ Scenario leakage prevented."
    )

    print(
        "✓ Source provenance preserved."
    )

    print(
        "✓ Rename behavior is represented in training."
    )

    print(
        "✓ Exactly 33 runtime features retained."
    )

    print("=" * 70)


if __name__ == "__main__":
    main()