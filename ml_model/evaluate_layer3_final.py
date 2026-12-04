"""
Layer 3 - FINAL TEST EVALUATION
===============================

Evaluates the LOCKED Layer 3 model and threshold on the
completely untouched final test set.

LOCKED MODEL
------------
RandomForestClassifier

LOCKED THRESHOLD
----------------
0.69

IMPORTANT
---------
The test set is used ONLY for final evaluation.

DO NOT:
    - tune the model
    - change the threshold
    - retrain using test data
    - modify preprocessing using test data

after seeing these results.

The test set contains the held-out Ransomsim3-inspired scenarios.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


# ================================================================
# LOCKED CONFIGURATION
# ================================================================

LOCKED_THRESHOLD = 0.69

LOCKED_MODEL_PATH = (
    Path(__file__).resolve().parent
    / "models"
    / "layer3_baseline_model.joblib"
)


# ================================================================
# PATHS
# ================================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

INPUT_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer3_prepared"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer3_training"
)


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    print("=" * 80)
    print(
        "LAYER 3 — FINAL TEST EVALUATION"
    )
    print("=" * 80)

    print()
    print(
        "LOCKED MODEL     : RandomForestClassifier"
    )

    print(
        f"LOCKED THRESHOLD : {LOCKED_THRESHOLD:.2f}"
    )

    print(
        "TEST SET         : 129 samples"
    )

    print()
    print(
        "WARNING:"
    )

    print(
        "The test set must not be used to tune or "
        "modify the model after this evaluation."
    )

    # ============================================================
    # LOAD TEST DATA
    # ============================================================

    print()
    print(
        "[1] Loading FINAL TEST SET..."
    )

    X_test_path = (
        INPUT_DIR
        / "X_test_processed.csv"
    )

    y_test_path = (
        INPUT_DIR
        / "y_test.csv"
    )

    if not X_test_path.exists():
        raise RuntimeError(
            f"Test feature file not found:\n"
            f"{X_test_path}"
        )

    if not y_test_path.exists():
        raise RuntimeError(
            f"Test label file not found:\n"
            f"{y_test_path}"
        )

    X_test = pd.read_csv(
        X_test_path
    )

    y_test = pd.read_csv(
        y_test_path
    )["label"].astype(int)

    print(
        f"✓ X_test shape: {X_test.shape}"
    )

    print(
        f"✓ y_test shape: {y_test.shape}"
    )

    print(
        f"✓ Test labels: "
        f"{y_test.value_counts().sort_index().to_dict()}"
    )

    # ============================================================
    # LOAD LOCKED MODEL
    # ============================================================

    print()
    print(
        "[2] Loading LOCKED Random Forest..."
    )

    if not LOCKED_MODEL_PATH.exists():
        raise RuntimeError(
            f"Locked model not found:\n"
            f"{LOCKED_MODEL_PATH}"
        )

    model = joblib.load(
        LOCKED_MODEL_PATH
    )

    print(
        f"✓ Loaded model: "
        f"{type(model).__name__}"
    )

    # ============================================================
    # PREDICTIONS
    # ============================================================

    print()
    print(
        "[3] Generating FINAL TEST predictions..."
    )

    if not hasattr(
        model,
        "predict_proba",
    ):
        raise RuntimeError(
            "Locked model does not support predict_proba()."
        )

    probabilities = (
        model.predict_proba(
            X_test
        )[:, 1]
    )

    if not np.isfinite(
        probabilities
    ).all():

        raise RuntimeError(
            "Non-finite probabilities detected."
        )

    predictions = (
        probabilities
        >= LOCKED_THRESHOLD
    ).astype(int)

    # ============================================================
    # METRICS
    # ============================================================

    accuracy = accuracy_score(
        y_test,
        predictions,
    )

    balanced_accuracy = (
        balanced_accuracy_score(
            y_test,
            predictions,
        )
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0,
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0,
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0,
    )

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1],
    ).ravel()

    specificity = (
        tn / (tn + fp)
        if (tn + fp) > 0
        else 0.0
    )

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0.0
    )

    false_negative_rate = (
        fn / (fn + tp)
        if (fn + tp) > 0
        else 0.0
    )

    roc_auc = roc_auc_score(
        y_test,
        probabilities,
    )

    # ============================================================
    # PRINT RESULTS
    # ============================================================

    print()
    print("=" * 80)
    print(
        "FINAL TEST RESULTS"
    )
    print("=" * 80)

    print(
        f"Accuracy            : "
        f"{accuracy * 100:.2f}%"
    )

    print(
        f"Balanced Accuracy   : "
        f"{balanced_accuracy * 100:.2f}%"
    )

    print(
        f"Precision           : "
        f"{precision * 100:.2f}%"
    )

    print(
        f"Recall              : "
        f"{recall * 100:.2f}%"
    )

    print(
        f"F1 Score            : "
        f"{f1 * 100:.2f}%"
    )

    print(
        f"Specificity         : "
        f"{specificity * 100:.2f}%"
    )

    print(
        f"False Positive Rate : "
        f"{false_positive_rate * 100:.2f}%"
    )

    print(
        f"False Negative Rate : "
        f"{false_negative_rate * 100:.2f}%"
    )

    print(
        f"ROC-AUC             : "
        f"{roc_auc:.4f}"
    )

    print()
    print(
        "CONFUSION MATRIX"
    )

    print(
        f"  True Negatives  (TN): {tn}"
    )

    print(
        f"  False Positives (FP): {fp}"
    )

    print(
        f"  False Negatives (FN): {fn}"
    )

    print(
        f"  True Positives  (TP): {tp}"
    )

    # ============================================================
    # TEST SET SCENARIO INFORMATION
    # ============================================================

    # This metadata is read only for reporting.
    # It is NOT used by the model.

    raw_metadata_path = (
        INPUT_DIR
        / "test_metadata.csv"
    )

    if raw_metadata_path.exists():

        raw_test = pd.read_csv(
            raw_metadata_path,
            keep_default_na=False,
        )

        print()
        print(
            "TEST SCENARIOS"
        )

        if "scenario_name" in raw_test.columns:

            print(
                raw_test[
                    "scenario_name"
                ]
                .value_counts()
                .to_string()
            )

        if "source" in raw_test.columns:

            print()
            print(
                "TEST SOURCES"
            )

            print(
                raw_test[
                    "source"
                ]
                .value_counts()
                .to_string()
            )

    # ============================================================
    # SAVE FINAL RESULTS
    # ============================================================

    results = {

        "stage": (
            "final_layer3_test_evaluation"
        ),

        "model": {
            "type": type(model).__name__,
            "path": str(
                LOCKED_MODEL_PATH
            ),
        },

        "locked_threshold":
            LOCKED_THRESHOLD,

        "test_rows":
            int(len(y_test)),

        "class_counts": {
            str(label): int(count)
            for label, count
            in y_test.value_counts().items()
        },

        "metrics": {
            "accuracy":
                float(accuracy),

            "balanced_accuracy":
                float(balanced_accuracy),

            "precision":
                float(precision),

            "recall":
                float(recall),

            "f1":
                float(f1),

            "specificity":
                float(specificity),

            "false_positive_rate":
                float(false_positive_rate),

            "false_negative_rate":
                float(false_negative_rate),

            "roc_auc":
                float(roc_auc),
        },

        "confusion_matrix": {
            "true_negatives":
                int(tn),

            "false_positives":
                int(fp),

            "false_negatives":
                int(fn),

            "true_positives":
                int(tp),
        },

        "test_set_used_for_training":
            False,

        "test_set_used_for_threshold_tuning":
            False,

        "note": (
            "Final test evaluation performed using the "
            "locked Random Forest model and threshold. "
            "No model or threshold changes should be "
            "made based on this result if this is used "
            "as the final reported benchmark."
        ),
    }

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    results_path = (
        OUTPUT_DIR
        / "final_test_results.json"
    )

    with results_path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            results,
            file,
            indent=4,
        )

    print()
    print(
        f"✓ Final results saved:\n"
        f"{results_path}"
    )

    # ============================================================
    # FINAL STATUS
    # ============================================================

    print()
    print("=" * 80)
    print(
        "FINAL TEST EVALUATION COMPLETE"
    )
    print("=" * 80)

    print()
    print(
        "The test set was evaluated using:"
    )

    print(
        "  Model     : RandomForestClassifier"
    )

    print(
        f"  Threshold : {LOCKED_THRESHOLD:.2f}"
    )

    print()
    print(
        "No test-set tuning was performed."
    )

    print("=" * 80)


if __name__ == "__main__":
    main()