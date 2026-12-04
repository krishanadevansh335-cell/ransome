"""
Layer 3 - Validation Threshold Optimization
============================================

Optimizes the ransomware probability threshold using the
VALIDATION dataset only.

IMPORTANT
---------
The FINAL TEST dataset is never used to choose the threshold.

The script evaluates multiple thresholds and reports:

    Accuracy
    Balanced Accuracy
    Precision
    Recall
    F1
    Specificity
    False Positive Rate
    False Negative Rate
    TP / TN / FP / FN

It evaluates the saved baseline model and determines the
best operating threshold according to the project's goal:

    MINIMIZE FALSE POSITIVES
    while preserving VERY HIGH RANSOMWARE RECALL

Outputs:

    ml_model/processed/layer3_training/
        threshold_results_<model>.csv
        threshold_optimization_summary.json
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

BASELINE_MODEL_PATH = (
    PROJECT_ROOT
    / "ml_model"
    / "models"
    / "layer3_baseline_model.joblib"
)


# ================================================================
# THRESHOLD SEARCH
# ================================================================

THRESHOLDS = np.round(
    np.arange(
        0.05,
        1.00,
        0.01,
    ),
    2,
)


# ================================================================
# PROJECT OBJECTIVE
# ================================================================

# We want very high ransomware recall while minimizing FPR.

MINIMUM_RECALL = 0.95

# Among thresholds satisfying the recall requirement,
# choose the threshold with the lowest FPR.
#
# Ties are broken by:
#   1. higher specificity
#   2. higher precision
#   3. higher F1
#   4. higher threshold


# ================================================================
# HELPERS
# ================================================================

def fail(message: str) -> None:
    raise RuntimeError(message)


def evaluate_threshold(
    y_true: pd.Series,
    probabilities: np.ndarray,
    threshold: float,
) -> dict:

    predictions = (
        probabilities >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1],
    ).ravel()

    accuracy = accuracy_score(
        y_true,
        predictions,
    )

    balanced_accuracy = (
        balanced_accuracy_score(
            y_true,
            predictions,
        )
    )

    precision = precision_score(
        y_true,
        predictions,
        zero_division=0,
    )

    recall = recall_score(
        y_true,
        predictions,
        zero_division=0,
    )

    f1 = f1_score(
        y_true,
        predictions,
        zero_division=0,
    )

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

    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy),
        "balanced_accuracy": float(
            balanced_accuracy
        ),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "specificity": float(specificity),
        "false_positive_rate": float(
            false_positive_rate
        ),
        "false_negative_rate": float(
            false_negative_rate
        ),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    }


def choose_best_threshold(
    results: list[dict],
) -> dict:

    eligible = [
        row
        for row in results
        if row["recall"] >= MINIMUM_RECALL
    ]

    # If no threshold preserves >=95% recall,
    # fall back to the threshold with the best recall,
    # then lowest FPR.
    if not eligible:

        ranked = sorted(
            results,
            key=lambda row: (
                -row["recall"],
                row["false_positive_rate"],
                -row["specificity"],
                -row["precision"],
                -row["f1"],
            ),
        )

        return ranked[0]

    ranked = sorted(
        eligible,
        key=lambda row: (
            row["false_positive_rate"],
            -row["specificity"],
            -row["precision"],
            -row["f1"],
            -row["threshold"],
        ),
    )

    return ranked[0]


def print_threshold_row(
    row: dict,
) -> None:

    print(
        f"{row['threshold']:>9.2f} "
        f"{row['accuracy'] * 100:>9.2f} "
        f"{row['precision'] * 100:>9.2f} "
        f"{row['recall'] * 100:>8.2f} "
        f"{row['specificity'] * 100:>11.2f} "
        f"{row['false_positive_rate'] * 100:>7.2f} "
        f"{row['f1'] * 100:>7.2f} "
        f"{row['true_negatives']:>3} "
        f"{row['false_positives']:>3} "
        f"{row['false_negatives']:>3} "
        f"{row['true_positives']:>3}"
    )


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    print("=" * 105)
    print(
        "LAYER 3 — VALIDATION THRESHOLD OPTIMIZATION"
    )
    print("=" * 105)

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # ============================================================
    # LOAD VALIDATION DATA
    # ============================================================

    print()
    print(
        "[1] Loading validation data..."
    )

    X_validation_path = (
        INPUT_DIR
        / "X_validation_processed.csv"
    )

    y_validation_path = (
        INPUT_DIR
        / "y_validation.csv"
    )

    if not X_validation_path.exists():
        fail(
            f"Validation features not found:\n"
            f"{X_validation_path}"
        )

    if not y_validation_path.exists():
        fail(
            f"Validation labels not found:\n"
            f"{y_validation_path}"
        )

    if not BASELINE_MODEL_PATH.exists():
        fail(
            f"Baseline model not found:\n"
            f"{BASELINE_MODEL_PATH}"
        )

    X_validation = pd.read_csv(
        X_validation_path
    )

    y_validation = pd.read_csv(
        y_validation_path
    )["label"].astype(int)

    print(
        f"✓ Validation shape: "
        f"{X_validation.shape}"
    )

    print(
        f"✓ Validation labels: "
        f"{y_validation.value_counts().sort_index().to_dict()}"
    )

    # ============================================================
    # LOAD SAVED BASELINE MODEL
    # ============================================================

    print()
    print(
        "[2] Loading saved baseline model..."
    )

    model = joblib.load(
        BASELINE_MODEL_PATH
    )

    model_name = type(model).__name__

    print(
        f"✓ Loaded model: "
        f"{model_name}"
    )

    # ============================================================
    # PROBABILITIES
    # ============================================================

    if not hasattr(
        model,
        "predict_proba",
    ):

        fail(
            "Selected model does not support predict_proba()."
        )

    probabilities = (
        model.predict_proba(
            X_validation
        )[:, 1]
    )

    if not np.isfinite(
        probabilities
    ).all():

        fail(
            "Non-finite probabilities detected."
        )

    print(
        "✓ Validation ransomware probabilities generated."
    )

    print(
        f"Probability range: "
        f"{probabilities.min():.6f} "
        f"to "
        f"{probabilities.max():.6f}"
    )

    # ============================================================
    # EVALUATE ALL THRESHOLDS
    # ============================================================

    print()
    print(
        "[3] Evaluating thresholds..."
    )

    results = []

    for threshold in THRESHOLDS:

        row = evaluate_threshold(
            y_validation,
            probabilities,
            float(threshold),
        )

        results.append(
            row
        )

    results_df = pd.DataFrame(
        results
    )

    # ============================================================
    # PRINT ALL THRESHOLDS
    # ============================================================

    print()
    print(
        "Threshold   Accuracy  Precision   Recall  "
        "Specificity     FPR      F1  TN  FP  FN  TP"
    )

    print(
        "-" * 105
    )

    for row in results:

        # Only print thresholds that are useful
        # around the operating region.
        if (
            0.30
            <= row["threshold"]
            <= 0.95
        ):

            print_threshold_row(
                row
            )

    # ============================================================
    # BEST THRESHOLD
    # ============================================================

    best = choose_best_threshold(
        results
    )

    print()
    print("=" * 105)
    print(
        "BEST VALIDATION THRESHOLD"
    )
    print("=" * 105)

    print(
        f"Selected model          : "
        f"{model_name}"
    )

    print(
        f"Minimum required recall : "
        f"{MINIMUM_RECALL * 100:.2f}%"
    )

    print(
        f"Selected threshold      : "
        f"{best['threshold']:.2f}"
    )

    print(
        f"Accuracy                : "
        f"{best['accuracy'] * 100:.2f}%"
    )

    print(
        f"Balanced accuracy       : "
        f"{best['balanced_accuracy'] * 100:.2f}%"
    )

    print(
        f"Precision               : "
        f"{best['precision'] * 100:.2f}%"
    )

    print(
        f"Recall                  : "
        f"{best['recall'] * 100:.2f}%"
    )

    print(
        f"F1                      : "
        f"{best['f1'] * 100:.2f}%"
    )

    print(
        f"Specificity             : "
        f"{best['specificity'] * 100:.2f}%"
    )

    print(
        f"False Positive Rate     : "
        f"{best['false_positive_rate'] * 100:.2f}%"
    )

    print(
        f"False Negative Rate     : "
        f"{best['false_negative_rate'] * 100:.2f}%"
    )

    print()
    print(
        "Confusion Matrix:"
    )

    print(
        f"  TN = {best['true_negatives']}"
    )

    print(
        f"  FP = {best['false_positives']}"
    )

    print(
        f"  FN = {best['false_negatives']}"
    )

    print(
        f"  TP = {best['true_positives']}"
    )

    # ============================================================
    # SAVE THRESHOLD RESULTS
    # ============================================================

    results_filename = (
        "threshold_results_"
        f"{model_name.lower()}.csv"
    )

    results_path = (
        OUTPUT_DIR
        / results_filename
    )

    results_df.to_csv(
        results_path,
        index=False,
    )

    print()
    print(
        f"✓ Full threshold table saved:\n"
        f"{results_path}"
    )

    # ============================================================
    # SAVE SUMMARY
    # ============================================================

    summary = {
        "stage": (
            "validation_threshold_optimization"
        ),

        "model_type": model_name,

        "validation_rows": int(
            len(X_validation)
        ),

        "validation_class_counts": {
            str(label): int(count)
            for label, count
            in y_validation
            .value_counts()
            .items()
        },

        "minimum_required_recall": (
            MINIMUM_RECALL
        ),

        "selected_threshold": (
            best["threshold"]
        ),

        "selected_metrics": best,

        "threshold_search": {
            "start": float(
                THRESHOLDS.min()
            ),
            "end": float(
                THRESHOLDS.max()
            ),
            "step": 0.01,
        },

        "selection_strategy": (
            "Among thresholds with recall >= "
            "minimum_required_recall, select the "
            "lowest false-positive rate. Ties are "
            "broken by specificity, precision, F1, "
            "then higher threshold."
        ),

        "test_set_used": False,

        "warning": (
            "The test dataset was not used for "
            "threshold selection. The selected "
            "threshold must be locked before final "
            "test evaluation."
        ),
    }

    summary_path = (
        OUTPUT_DIR
        / "threshold_optimization_summary.json"
    )

    with summary_path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            summary,
            file,
            indent=4,
        )

    print(
        f"✓ Threshold summary saved:\n"
        f"{summary_path}"
    )

    # ============================================================
    # FINAL
    # ============================================================

    print()
    print("=" * 105)
    print(
        "THRESHOLD OPTIMIZATION COMPLETE"
    )
    print("=" * 105)

    print()
    print(
        "IMPORTANT:"
    )

    print(
        "✓ Threshold selected using VALIDATION only."
    )

    print(
        "✓ FINAL TEST SET was not used."
    )

    print(
        "✓ Selected threshold is NOT yet a production "
        "threshold until the final test evaluation."
    )

    print("=" * 105)


if __name__ == "__main__":
    main()