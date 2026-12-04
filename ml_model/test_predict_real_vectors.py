"""
Layer 3 - Real Vector Inference Test
====================================

Tests the production predict.py interface using REAL
33-feature Layer-2 vectors from the prepared FINAL TEST dataset.

IMPORTANT
---------
This script does NOT:

    - retrain the model
    - change the model
    - change the threshold
    - fit preprocessing
    - modify the test set

It only feeds real Layer-2 feature dictionaries into
ml_model.predict.predict().

Purpose:
    Verify the complete:

        33 raw features
              ↓
        predict.py
              ↓
        preprocessing
              ↓
        locked Random Forest
              ↓
        prediction

The test labels are used ONLY for reporting/comparison.
"""

from __future__ import annotations

import time
from pathlib import Path

import pandas as pd

from ml_model.feature_extraction.feature_schema import (
    FEATURE_NAMES,
)
from ml_model.predict import (
    predict,
    get_model_info,
)


# ================================================================
# PATHS
# ================================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

PREPARED_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer2_prepared"
)

X_TEST_PATH = (
    PREPARED_DIR
    / "X_test_33.csv"
)

Y_TEST_PATH = (
    PREPARED_DIR
    / "y_test_33.csv"
)

TEST_METADATA_PATH = (
    PREPARED_DIR
    / "test_metadata.csv"
)


# ================================================================
# HELPERS
# ================================================================

def fail(message: str) -> None:
    raise RuntimeError(message)


def build_feature_dictionary(
    row: pd.Series,
) -> dict:

    return {
        feature_name: row[
            feature_name
        ]
        for feature_name in FEATURE_NAMES
    }


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    print("=" * 80)
    print(
        "LAYER 3 — REAL 33-FEATURE PREDICTION TEST"
    )
    print("=" * 80)

    # ============================================================
    # MODEL INFO
    # ============================================================

    print()
    print(
        "[1] Locked model information"
    )

    info = get_model_info()

    print(
        f"Model       : {info['model']}"
    )

    print(
        f"Version     : {info['version']}"
    )

    print(
        f"Status      : {info['status']}"
    )

    print(
        f"Threshold   : {info['threshold']}"
    )

    print(
        f"Features    : {info['feature_count']}"
    )

    if info["feature_count"] != 33:
        fail(
            "Locked model does not expect exactly "
            "33 runtime features."
        )

    # ============================================================
    # LOAD REAL TEST DATA
    # ============================================================

    print()
    print(
        "[2] Loading real Layer-2 test vectors..."
    )

    if not X_TEST_PATH.exists():
        fail(
            f"Missing test feature file:\n"
            f"{X_TEST_PATH}"
        )

    if not Y_TEST_PATH.exists():
        fail(
            f"Missing test label file:\n"
            f"{Y_TEST_PATH}"
        )

    X_test = pd.read_csv(
        X_TEST_PATH,
        keep_default_na=False,
    )

    y_test = pd.read_csv(
        Y_TEST_PATH,
        keep_default_na=False,
    )["label"].astype(int)

    if list(X_test.columns) != list(
        FEATURE_NAMES
    ):
        fail(
            "Real test feature order does not match "
            "the canonical 33-feature schema."
        )

    if len(X_test) != len(y_test):
        fail(
            "X_test and y_test row counts differ."
        )

    print(
        f"✓ Test vectors: {len(X_test)}"
    )

    print(
        f"✓ Test shape: {X_test.shape}"
    )

    print(
        f"✓ Labels: "
        f"{y_test.value_counts().sort_index().to_dict()}"
    )

    # ============================================================
    # OPTIONAL METADATA
    # ============================================================

    metadata = None

    if TEST_METADATA_PATH.exists():

        metadata = pd.read_csv(
            TEST_METADATA_PATH,
            keep_default_na=False,
        )

        print(
            f"✓ Test metadata loaded: "
            f"{metadata.shape}"
        )

    # ============================================================
    # RUN REAL INFERENCE
    # ============================================================

    print()
    print(
        "[3] Running predict.py on every real test vector..."
    )

    total_start = time.perf_counter()

    predictions = []

    correct = 0

    ransomware_predictions = 0
    safe_predictions = 0

    total_inference_ms = 0.0

    for index in range(
        len(X_test)
    ):

        row = X_test.iloc[
            index
        ]

        features = (
            build_feature_dictionary(
                row
            )
        )

        result = predict(
            features
        )

        actual = int(
            y_test.iloc[index]
        )

        predicted = (
            1
            if result["classification"]
            == "RANSOMWARE"
            else 0
        )

        probability = result[
            "ransomware_probability"
        ]

        predictions.append(
            {
                "index": index,
                "actual": actual,
                "predicted": predicted,
                "classification":
                    result["classification"],
                "probability":
                    probability,
                "confidence":
                    result["confidence"],
                "risk_score":
                    result["risk_score"],
                "inference_ms":
                    result["inference_ms"],
            }
        )

        total_inference_ms += (
            result["inference_ms"]
        )

        if predicted == actual:
            correct += 1

        if predicted == 1:
            ransomware_predictions += 1
        else:
            safe_predictions += 1

    total_elapsed_ms = (
        time.perf_counter()
        - total_start
    ) * 1000.0

    results_df = pd.DataFrame(
        predictions
    )

    # ============================================================
    # INTERFACE VALIDATION
    # ============================================================

    print()
    print(
        "[4] Validating prediction outputs..."
    )

    if not (
        results_df["classification"]
        .isin(
            [
                "SAFE",
                "RANSOMWARE",
            ]
        )
        .all()
    ):
        fail(
            "Invalid classification returned "
            "by predict.py."
        )

    if not (
        results_df[
            "probability"
        ].between(
            0.0,
            1.0,
        )
        .all()
    ):
        fail(
            "Invalid probability returned."
        )

    if not (
        results_df[
            "risk_score"
        ].between(
            0,
            100,
        )
        .all()
    ):
        fail(
            "Invalid risk score returned."
        )

    if (
        results_df[
            "inference_ms"
        ]
        <= 0
    ).any():
        fail(
            "Invalid inference timing returned."
        )

    print(
        "✓ All predictions returned valid classifications."
    )

    print(
        "✓ All probabilities are between 0 and 1."
    )

    print(
        "✓ All risk scores are between 0 and 100."
    )

    print(
        "✓ All inference times are valid."
    )

    # ============================================================
    # SUMMARY
    # ============================================================

    accuracy = (
        correct
        / len(X_test)
    )

    average_inference_ms = (
        total_inference_ms
        / len(X_test)
    )

    print()
    print("=" * 80)
    print(
        "REAL VECTOR INFERENCE SUMMARY"
    )
    print("=" * 80)

    print(
        f"Samples tested         : "
        f"{len(X_test)}"
    )

    print(
        f"Correct predictions    : "
        f"{correct}"
    )

    print(
        f"Predictions incorrect  : "
        f"{len(X_test) - correct}"
    )

    print(
        f"Prediction agreement   : "
        f"{accuracy * 100:.2f}%"
    )

    print(
        f"Ransomware predictions : "
        f"{ransomware_predictions}"
    )

    print(
        f"SAFE predictions       : "
        f"{safe_predictions}"
    )

    print(
        f"Average inference      : "
        f"{average_inference_ms:.4f} ms"
    )

    print(
        f"Total inference time   : "
        f"{total_elapsed_ms:.2f} ms"
    )

    # ============================================================
    # SOURCE / SCENARIO BREAKDOWN
    # ============================================================

    if metadata is not None:

        print()
        print(
            "=" * 80
        )

        print(
            "SCENARIO-LEVEL PREDICTION CHECK"
        )

        print(
            "=" * 80
        )

        report = (
            metadata[
                [
                    "sample_id",
                    "label",
                    "scenario_name",
                    "source",
                ]
            ]
            .copy()
        )

        report["predicted"] = (
            results_df["predicted"]
            .values
        )

        report["correct"] = (
            report["label"]
            == report["predicted"]
        )

        scenario_accuracy = (
            report
            .groupby(
                [
                    "source",
                    "scenario_name",
                ]
            )["correct"]
            .agg(
                [
                    "count",
                    "mean",
                ]
            )
        )

        for (
            source,
            scenario,
        ), row in scenario_accuracy.iterrows():

            print(
                f"{source:22} | "
                f"{scenario:32} | "
                f"{int(row['count']):3d} samples | "
                f"{row['mean'] * 100:6.2f}%"
            )

    # ============================================================
    # SHOW MISMATCHES
    # ============================================================

    mismatches = (
        results_df[
            results_df["actual"]
            != results_df["predicted"]
        ]
    )

    print()
    print(
        "=" * 80
    )

    print(
        "MISMATCH ANALYSIS"
    )

    print(
        "=" * 80
    )

    if mismatches.empty:

        print(
            "✓ No prediction mismatches."
        )

    else:

        print(
            f"⚠ Mismatches: "
            f"{len(mismatches)}"
        )

        mismatch_indices = (
            mismatches["index"]
            .tolist()
        )

        for index in (
            mismatch_indices
        ):

            row = (
                results_df[
                    results_df["index"]
                    == index
                ]
                .iloc[0]
            )

            print(
                f"\nSample index: {index}"
            )

            print(
                f"Actual     : "
                f"{row['actual']}"
            )

            print(
                f"Predicted  : "
                f"{row['predicted']}"
            )

            print(
                f"Classification: "
                f"{row['classification']}"
            )

            print(
                f"Probability: "
                f"{row['probability']:.6f}"
            )

            print(
                f"Risk score : "
                f"{row['risk_score']}"
            )

    # ============================================================
    # SAVE REPORT
    # ============================================================

    output_path = (
        PROJECT_ROOT
        / "ml_model"
        / "processed"
        / "layer3_training"
        / "real_vector_prediction_test.csv"
    )

    results_df.to_csv(
        output_path,
        index=False,
    )

    print()
    print(
        f"✓ Prediction report saved:\n"
        f"{output_path}"
    )

    # ============================================================
    # FINAL
    # ============================================================

    print()
    print("=" * 80)

    if mismatches.empty:

        print(
            "REAL VECTOR PREDICTION TEST PASSED"
        )

    else:

        print(
            "REAL VECTOR PREDICTION TEST COMPLETED"
        )

        print(
            "Mismatches were detected and reported."
        )

    print("=" * 80)


if __name__ == "__main__":
    main()