"""
Layer 3 - Lock Final Model

Locks the already-evaluated Layer 3 model configuration.

LOCKED:
    Model       : RandomForestClassifier
    Threshold   : 0.69

This script does NOT retrain the model.
It copies/records the already evaluated model and
its preprocessing pipeline as the official Layer 3 artifact.
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import joblib


PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

MODEL_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "models"
)

PROCESSED_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
)

PREPROCESSING_DIR = (
    PROCESSED_DIR
    / "layer3_prepared"
)

TRAINING_DIR = (
    PROCESSED_DIR
    / "layer3_training"
)

SOURCE_MODEL = (
    MODEL_DIR
    / "layer3_baseline_model.joblib"
)

SOURCE_PREPROCESSOR = (
    PREPROCESSING_DIR
    / "preprocessing_pipeline.joblib"
)

LOCKED_MODEL = (
    MODEL_DIR
    / "layer3_model.joblib"
)

LOCKED_METADATA = (
    MODEL_DIR
    / "layer3_metadata.json"
)

LOCKED_THRESHOLD = 0.69


FINAL_TEST_RESULTS = (
    TRAINING_DIR
    / "final_test_results.json"
)


def main() -> None:

    print("=" * 70)
    print("LOCKING FINAL LAYER 3 MODEL")
    print("=" * 70)

    # ------------------------------------------------------------
    # Validate source artifacts
    # ------------------------------------------------------------

    required = [
        SOURCE_MODEL,
        SOURCE_PREPROCESSOR,
        FINAL_TEST_RESULTS,
    ]

    for path in required:

        if not path.exists():

            raise RuntimeError(
                f"Required artifact missing:\n{path}"
            )

    print(
        "\n✓ Source model exists."
    )

    print(
        "✓ Preprocessing pipeline exists."
    )

    print(
        "✓ Final test results exist."
    )

    # ------------------------------------------------------------
    # Load final test result
    # ------------------------------------------------------------

    with FINAL_TEST_RESULTS.open(
        "r",
        encoding="utf-8",
    ) as file:

        test_results = json.load(file)

    # ------------------------------------------------------------
    # Verify locked test benchmark
    # ------------------------------------------------------------

    saved_threshold = test_results.get(
        "locked_threshold"
    )

    if saved_threshold != LOCKED_THRESHOLD:

        raise RuntimeError(
            "Threshold mismatch.\n"
            f"Expected: {LOCKED_THRESHOLD}\n"
            f"Found: {saved_threshold}"
        )

    model_type = (
        test_results
        .get("model", {})
        .get("type")
    )

    if model_type != "RandomForestClassifier":

        raise RuntimeError(
            "Final test was not performed with "
            "RandomForestClassifier."
        )

    print(
        "\n✓ Final test confirms "
        "RandomForestClassifier."
    )

    print(
        f"✓ Final threshold confirmed: "
        f"{LOCKED_THRESHOLD:.2f}"
    )

    # ------------------------------------------------------------
    # Copy model artifact
    # ------------------------------------------------------------

    shutil.copy2(
        SOURCE_MODEL,
        LOCKED_MODEL,
    )

    print(
        f"\n✓ Locked model created:\n"
        f"{LOCKED_MODEL}"
    )

    # ------------------------------------------------------------
    # Verify model type
    # ------------------------------------------------------------

    model = joblib.load(
        LOCKED_MODEL
    )

    actual_model_type = (
        type(model).__name__
    )

    if actual_model_type != (
        "RandomForestClassifier"
    ):

        raise RuntimeError(
            "Locked model type mismatch."
        )

    print(
        "✓ Locked artifact verified."
    )

    # ------------------------------------------------------------
    # Verify preprocessing artifact
    # ------------------------------------------------------------

    preprocessing = joblib.load(
        SOURCE_PREPROCESSOR
    )

    print(
        "✓ Preprocessing pipeline verified."
    )

    # ------------------------------------------------------------
    # Metadata
    # ------------------------------------------------------------

    metadata = {

        "artifact_name":
            "Layer 3 Ransomware Detector",

        "artifact_version":
            "1.0.0",

        "status":
            "LOCKED",

        "locked_at":
            datetime.now(
                timezone.utc
            ).isoformat(),

        "model": {
            "type":
                "RandomForestClassifier",

            "artifact":
                str(LOCKED_MODEL),

            "source_artifact":
                str(SOURCE_MODEL),
        },

        "decision": {
            "threshold":
                LOCKED_THRESHOLD,

            "positive_class":
                1,

            "positive_class_name":
                "RANSOMWARE_LIKE",

            "negative_class":
                0,

            "negative_class_name":
                "BENIGN",
        },

        "runtime_input": {
            "feature_count":
                33,

            "schema":
                (
                    "ml_model.feature_extraction."
                    "feature_schema.FEATURE_NAMES"
                ),

            "categorical_feature":
                "most_common_extension",
        },

        "preprocessing": {
            "artifact":
                str(SOURCE_PREPROCESSOR),

            "fitted_on":
                "training_data_only",

            "numeric": [
                "median_imputation",
                "zero_variance_removal",
                "standard_scaling",
            ],

            "categorical": [
                "most_frequent_imputation",
                "one_hot_encoding",
                "handle_unknown_ignore",
            ],
        },

        "development_dataset": {
            "total_samples":
                359,

            "training_samples":
                160,

            "validation_samples":
                70,

            "final_test_samples":
                129,

            "sources": [
                "internal_controlled",
                "cashcat_inspired",
                "ransomsim3_inspired",
            ],
        },

        "final_test_performance":
            test_results.get(
                "metrics",
                {}
            ),

        "final_confusion_matrix":
            test_results.get(
                "confusion_matrix",
                {}
            ),

        "test_integrity": {
            "used_for_training":
                False,

            "used_for_threshold_tuning":
                False,
        },

        "deployment_note": (
            "This model is the locked Layer 3 "
            "development artifact. Do not retrain, "
            "retune the threshold, or modify the "
            "preprocessing pipeline without creating "
            "a new model version and repeating the "
            "validation/test protocol."
        ),
    }

    with LOCKED_METADATA.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            metadata,
            file,
            indent=4,
        )

    print(
        f"✓ Locked metadata created:\n"
        f"{LOCKED_METADATA}"
    )

    # ------------------------------------------------------------
    # Final summary
    # ------------------------------------------------------------

    metrics = metadata[
        "final_test_performance"
    ]

    print()
    print("=" * 70)
    print("LAYER 3 MODEL LOCKED")
    print("=" * 70)

    print(
        "\nMODEL:"
    )

    print(
        "  RandomForestClassifier"
    )

    print(
        f"  Threshold: {LOCKED_THRESHOLD:.2f}"
    )

    print(
        "\nFINAL TEST:"
    )

    print(
        f"  Accuracy           : "
        f"{metrics.get('accuracy', 0) * 100:.2f}%"
    )

    print(
        f"  Precision          : "
        f"{metrics.get('precision', 0) * 100:.2f}%"
    )

    print(
        f"  Recall             : "
        f"{metrics.get('recall', 0) * 100:.2f}%"
    )

    print(
        f"  F1                 : "
        f"{metrics.get('f1', 0) * 100:.2f}%"
    )

    print(
        f"  Specificity        : "
        f"{metrics.get('specificity', 0) * 100:.2f}%"
    )

    print(
        f"  False Positive Rate: "
        f"{metrics.get('false_positive_rate', 0) * 100:.2f}%"
    )

    print()
    print(
        "STATUS: LOCKED"
    )

    print(
        "\nDo not modify this model or threshold "
        "without creating a new model version."
    )

    print("=" * 70)


if __name__ == "__main__":
    main()