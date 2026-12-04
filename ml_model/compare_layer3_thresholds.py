"""
Layer 3 - Compare Optimized Random Forest vs Logistic Regression

Uses the SAME validation set to:

1. Load the currently trained Random Forest and Logistic Regression
2. Generate validation ransomware probabilities
3. Search thresholds from 0.05 -> 0.99
4. Require recall >= 95%
5. Minimize false-positive rate
6. Compare the best operating point for each model

IMPORTANT
---------
The final 129-sample test set is NEVER loaded by this script.

The selected model/threshold is NOT locked automatically.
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

MODEL_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "models"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer3_training"
)

RF_MODEL_PATH = (
    MODEL_DIR
    / "layer3_baseline_model.joblib"
)

# Logistic Regression was trained in the same training script but
# was not previously saved separately. We therefore retrain it
# from the already-preprocessed TRAIN data so that it uses the
# exact same data and preprocessing.

LOGISTIC_OUTPUT_PATH = (
    MODEL_DIR
    / "layer3_logistic_regression_baseline.joblib"
)


# ================================================================
# CONFIGURATION
# ================================================================

MINIMUM_RECALL = 0.95

THRESHOLDS = np.round(
    np.arange(
        0.05,
        1.00,
        0.01,
    ),
    2,
)


# ================================================================
# METRICS
# ================================================================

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

    fpr = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0.0
    )

    fnr = (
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
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fnr),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    }


def select_best_threshold(
    results: list[dict],
) -> dict:

    eligible = [
        row
        for row in results
        if row["recall"] >= MINIMUM_RECALL
    ]

    if not eligible:
        return sorted(
            results,
            key=lambda row: (
                -row["recall"],
                row["false_positive_rate"],
                -row["specificity"],
                -row["precision"],
                -row["f1"],
            ),
        )[0]

    return sorted(
        eligible,
        key=lambda row: (
            row["false_positive_rate"],
            -row["specificity"],
            -row["precision"],
            -row["f1"],
            -row["threshold"],
        ),
    )[0]


def print_best(
    model_name: str,
    result: dict,
) -> None:

    print()
    print("-" * 70)
    print(model_name)
    print("-" * 70)

    print(
        f"Best threshold       : "
        f"{result['threshold']:.2f}"
    )

    print(
        f"Accuracy             : "
        f"{result['accuracy'] * 100:.2f}%"
    )

    print(
        f"Balanced Accuracy    : "
        f"{result['balanced_accuracy'] * 100:.2f}%"
    )

    print(
        f"Precision            : "
        f"{result['precision'] * 100:.2f}%"
    )

    print(
        f"Recall               : "
        f"{result['recall'] * 100:.2f}%"
    )

    print(
        f"F1                   : "
        f"{result['f1'] * 100:.2f}%"
    )

    print(
        f"Specificity          : "
        f"{result['specificity'] * 100:.2f}%"
    )

    print(
        f"False Positive Rate  : "
        f"{result['false_positive_rate'] * 100:.2f}%"
    )

    print(
        f"False Negative Rate  : "
        f"{result['false_negative_rate'] * 100:.2f}%"
    )

    print()
    print(
        "Confusion Matrix:"
    )

    print(
        f"  TN={result['true_negatives']} "
        f"FP={result['false_positives']}"
    )

    print(
        f"  FN={result['false_negatives']} "
        f"TP={result['true_positives']}"
    )


def save_json(
    path: Path,
    data: dict,
) -> None:

    with path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            data,
            file,
            indent=4,
        )


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    print("=" * 80)
    print(
        "LAYER 3 — OPTIMIZED MODEL COMPARISON"
    )
    print("=" * 80)

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # ============================================================
    # LOAD DATA
    # ============================================================

    print()
    print(
        "[1] Loading TRAIN and VALIDATION data..."
    )

    X_train = pd.read_csv(
        INPUT_DIR
        / "X_train_processed.csv"
    )

    y_train = pd.read_csv(
        INPUT_DIR
        / "y_train.csv"
    )["label"].astype(int)

    X_validation = pd.read_csv(
        INPUT_DIR
        / "X_validation_processed.csv"
    )

    y_validation = pd.read_csv(
        INPUT_DIR
        / "y_validation.csv"
    )["label"].astype(int)

    print(
        f"✓ X_train: "
        f"{X_train.shape}"
    )

    print(
        f"✓ X_validation: "
        f"{X_validation.shape}"
    )

    print(
        f"✓ Validation labels: "
        f"{y_validation.value_counts().sort_index().to_dict()}"
    )

    # ============================================================
    # LOAD RANDOM FOREST
    # ============================================================

    print()
    print(
        "[2] Loading Random Forest..."
    )

    if not RF_MODEL_PATH.exists():
        raise RuntimeError(
            f"Random Forest model not found:\n"
            f"{RF_MODEL_PATH}"
        )

    rf_model = joblib.load(
        RF_MODEL_PATH
    )

    print(
        f"✓ Loaded: "
        f"{type(rf_model).__name__}"
    )

    # ============================================================
    # RETRAIN LOGISTIC REGRESSION
    # ============================================================

    print()
    print(
        "[3] Training Logistic Regression "
        "from the same TRAINING data..."
    )

    from sklearn.linear_model import (
        LogisticRegression,
    )

    logistic_model = LogisticRegression(
        class_weight="balanced",
        max_iter=5000,
        random_state=42,
    )

    logistic_model.fit(
        X_train,
        y_train,
    )

    joblib.dump(
        logistic_model,
        LOGISTIC_OUTPUT_PATH,
    )

    print(
        "✓ Logistic Regression trained."
    )

    print(
        f"✓ Saved:\n"
        f"{LOGISTIC_OUTPUT_PATH}"
    )

    # ============================================================
    # GENERATE VALIDATION PROBABILITIES
    # ============================================================

    print()
    print(
        "[4] Generating validation probabilities..."
    )

    rf_probabilities = (
        rf_model.predict_proba(
            X_validation
        )[:, 1]
    )

    logistic_probabilities = (
        logistic_model.predict_proba(
            X_validation
        )[:, 1]
    )

    # ============================================================
    # OPTIMIZE BOTH
    # ============================================================

    print()
    print(
        "[5] Optimizing thresholds..."
    )

    model_probabilities = {
        "RandomForestClassifier":
            rf_probabilities,

        "LogisticRegression":
            logistic_probabilities,
    }

    best_results = {}

    all_results = {}

    for (
        model_name,
        probabilities,
    ) in model_probabilities.items():

        threshold_results = []

        for threshold in THRESHOLDS:

            threshold_results.append(
                evaluate_threshold(
                    y_validation,
                    probabilities,
                    float(threshold),
                )
            )

        best = select_best_threshold(
            threshold_results
        )

        best_results[
            model_name
        ] = best

        all_results[
            model_name
        ] = threshold_results

        csv_name = (
            "threshold_results_"
            f"{model_name.lower()}.csv"
        )

        pd.DataFrame(
            threshold_results
        ).to_csv(
            OUTPUT_DIR / csv_name,
            index=False,
        )

        print(
            f"✓ {model_name} threshold results saved."
        )

    # ============================================================
    # BEST RESULTS
    # ============================================================

    print()
    print(
        "[6] BEST VALIDATION OPERATING POINTS"
    )

    for (
        model_name,
        result,
    ) in best_results.items():

        print_best(
            model_name,
            result,
        )

    # ============================================================
    # DIRECT COMPARISON
    # ============================================================

    print()
    print("=" * 80)
    print(
        "DIRECT OPTIMIZED MODEL COMPARISON"
    )
    print("=" * 80)

    rows = []

    for (
        model_name,
        result,
    ) in best_results.items():

        rows.append(
            {
                "model": model_name,
                "threshold": result[
                    "threshold"
                ],
                "accuracy": result[
                    "accuracy"
                ],
                "balanced_accuracy":
                    result[
                        "balanced_accuracy"
                    ],
                "precision": result[
                    "precision"
                ],
                "recall": result[
                    "recall"
                ],
                "f1": result[
                    "f1"
                ],
                "specificity": result[
                    "specificity"
                ],
                "false_positive_rate":
                    result[
                        "false_positive_rate"
                    ],
                "false_negative_rate":
                    result[
                        "false_negative_rate"
                    ],
                "true_negatives":
                    result[
                        "true_negatives"
                    ],
                "false_positives":
                    result[
                        "false_positives"
                    ],
                "false_negatives":
                    result[
                        "false_negatives"
                    ],
                "true_positives":
                    result[
                        "true_positives"
                    ],
            }
        )

    comparison_df = pd.DataFrame(
        rows
    )

    print(
        comparison_df.to_string(
            index=False,
            float_format=lambda x:
                f"{x:.4f}",
        )
    )

    comparison_path = (
        OUTPUT_DIR
        / "optimized_model_comparison.csv"
    )

    comparison_df.to_csv(
        comparison_path,
        index=False,
    )

    print()
    print(
        f"✓ Comparison saved:\n"
        f"{comparison_path}"
    )

    # ============================================================
    # PRELIMINARY WINNER
    # ============================================================

    # Primary:
    #   lowest FPR
    #
    # Subject to:
    #   recall >= 95%
    #
    # Tie-break:
    #   specificity
    #   precision
    #   F1
    #   accuracy

    winner = sorted(
        rows,
        key=lambda row: (
            row[
                "false_positive_rate"
            ],
            -row["specificity"],
            -row["precision"],
            -row["f1"],
            -row["accuracy"],
        ),
    )[0]

    print()
    print("=" * 80)
    print(
        "PRELIMINARY MODEL WINNER"
    )
    print("=" * 80)

    print(
        f"Model     : "
        f"{winner['model']}"
    )

    print(
        f"Threshold : "
        f"{winner['threshold']:.2f}"
    )

    print(
        f"Accuracy  : "
        f"{winner['accuracy'] * 100:.2f}%"
    )

    print(
        f"Recall    : "
        f"{winner['recall'] * 100:.2f}%"
    )

    print(
        f"FPR       : "
        f"{winner['false_positive_rate'] * 100:.2f}%"
    )

    print(
        f"F1        : "
        f"{winner['f1'] * 100:.2f}%"
    )

    print()
    print(
        "IMPORTANT:"
    )

    print(
        "This winner is based on VALIDATION only."
    )

    print(
        "The 129-sample TEST SET has not been accessed."
    )

    print(
        "Do NOT change the model or threshold after "
        "looking at the final test results."
    )

    # ============================================================
    # SAVE SUMMARY
    # ============================================================

    summary = {
        "stage": (
            "optimized_layer3_model_comparison"
        ),

        "minimum_required_recall":
            MINIMUM_RECALL,

        "validation_rows":
            len(y_validation),

        "models": best_results,

        "preliminary_winner": winner,

        "test_set_used": False,

        "warning": (
            "Preliminary winner selected using "
            "validation data only. Final model and "
            "threshold must be locked before evaluating "
            "the untouched test set."
        ),
    }

    summary_path = (
        OUTPUT_DIR
        / "optimized_model_comparison.json"
    )

    save_json(
        summary_path,
        summary,
    )

    print()
    print(
        f"✓ Summary saved:\n"
        f"{summary_path}"
    )

    print()
    print("=" * 80)
    print(
        "OPTIMIZED MODEL COMPARISON COMPLETE"
    )
    print("=" * 80)


if __name__ == "__main__":
    main()