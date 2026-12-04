"""
Layer 3 - Model Training
========================

Trains and compares candidate ransomware classifiers using the
preprocessed Layer 2 feature matrices.

Models:
    1. Random Forest
    2. Logistic Regression
    3. XGBoost (when installed)

IMPORTANT
---------
The final test set is NOT used for model selection.

Model selection is based on validation performance.

This version is intentionally a BASELINE experiment because the
current training split has some ransomware-relevant rename features
with zero variance. The resulting model must not yet be treated as
the final production model.

Input:
    ml_model/processed/layer3_prepared/

Output:
    ml_model/models/
    ml_model/processed/layer3_training/
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd

from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.ensemble import RandomForestClassifier


# ================================================================
# OPTIONAL XGBOOST
# ================================================================

try:
    from xgboost import XGBClassifier

    XGBOOST_AVAILABLE = True

except ImportError:
    XGBOOST_AVAILABLE = False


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


# ================================================================
# CONFIGURATION
# ================================================================

RANDOM_STATE = 42

# Probability threshold for baseline evaluation.
#
# This is NOT the final threshold.
# Threshold optimization will happen later.
BASELINE_THRESHOLD = 0.50


# ================================================================
# HELPERS
# ================================================================

def fail(message: str) -> None:
    raise RuntimeError(message)


def load_X(
    path: Path,
    name: str,
) -> pd.DataFrame:

    if not path.exists():
        fail(
            f"{name} does not exist:\n{path}"
        )

    df = pd.read_csv(path)

    if df.empty:
        fail(
            f"{name} is empty."
        )

    return df


def load_y(
    path: Path,
    name: str,
) -> pd.Series:

    if not path.exists():
        fail(
            f"{name} does not exist:\n{path}"
        )

    df = pd.read_csv(path)

    if "label" not in df.columns:
        fail(
            f"{name} does not contain 'label'."
        )

    y = df["label"].astype(int)

    invalid = (
        set(y.unique())
        - {0, 1}
    )

    if invalid:
        fail(
            f"{name} contains invalid labels: "
            f"{invalid}"
        )

    return y


def evaluate_predictions(
    y_true: pd.Series,
    probabilities: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:

    predictions = (
        probabilities
        >= threshold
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

    try:
        roc_auc = roc_auc_score(
            y_true,
            probabilities,
        )

    except ValueError:
        roc_auc = float("nan")

    return {
        "threshold": float(threshold),

        "accuracy": float(
            accuracy
        ),

        "balanced_accuracy": float(
            balanced_accuracy
        ),

        "precision": float(
            precision
        ),

        "recall": float(
            recall
        ),

        "f1": float(
            f1
        ),

        "specificity": float(
            specificity
        ),

        "false_positive_rate": float(
            false_positive_rate
        ),

        "false_negative_rate": float(
            false_negative_rate
        ),

        "roc_auc": float(
            roc_auc
        ),

        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
    }


def print_metrics(
    model_name: str,
    metrics: Dict[str, Any],
) -> None:

    print()
    print(
        f"--- {model_name} ---"
    )

    print(
        f"Threshold          : "
        f"{metrics['threshold']:.2f}"
    )

    print(
        f"Accuracy           : "
        f"{metrics['accuracy'] * 100:.2f}%"
    )

    print(
        f"Balanced Accuracy  : "
        f"{metrics['balanced_accuracy'] * 100:.2f}%"
    )

    print(
        f"Precision          : "
        f"{metrics['precision'] * 100:.2f}%"
    )

    print(
        f"Recall             : "
        f"{metrics['recall'] * 100:.2f}%"
    )

    print(
        f"F1                 : "
        f"{metrics['f1'] * 100:.2f}%"
    )

    print(
        f"Specificity        : "
        f"{metrics['specificity'] * 100:.2f}%"
    )

    print(
        f"False Positive Rate: "
        f"{metrics['false_positive_rate'] * 100:.2f}%"
    )

    print(
        f"False Negative Rate: "
        f"{metrics['false_negative_rate'] * 100:.2f}%"
    )

    print(
        f"ROC-AUC            : "
        f"{metrics['roc_auc']:.4f}"
    )

    print()
    print(
        "Confusion Matrix:"
    )

    print(
        f"  TN={metrics['true_negatives']} "
        f"FP={metrics['false_positives']}"
    )

    print(
        f"  FN={metrics['false_negatives']} "
        f"TP={metrics['true_positives']}"
    )


def save_json(
    path: Path,
    data: Dict[str, Any],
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
# MODEL BUILDERS
# ================================================================

def build_models() -> Dict[str, Any]:

    models: Dict[str, Any] = {}

    # ------------------------------------------------------------
    # Random Forest
    # ------------------------------------------------------------

    models["random_forest"] = (
        RandomForestClassifier(
            n_estimators=500,
            class_weight="balanced",
            max_features="sqrt",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )
    )

    # ------------------------------------------------------------
    # Logistic Regression
    # ------------------------------------------------------------

    models["logistic_regression"] = (
        LogisticRegression(
            class_weight="balanced",
            max_iter=5000,
            random_state=RANDOM_STATE,
        )
    )

    # ------------------------------------------------------------
    # XGBoost
    # ------------------------------------------------------------

    if XGBOOST_AVAILABLE:

        models["xgboost"] = (
            XGBClassifier(
                n_estimators=400,
                max_depth=5,
                learning_rate=0.05,
                subsample=0.9,
                colsample_bytree=0.9,
                objective="binary:logistic",
                eval_metric="logloss",
                random_state=RANDOM_STATE,
                n_jobs=-1,
            )
        )

    return models


# ================================================================
# MAIN
# ================================================================

def main() -> None:

    print("=" * 70)
    print(
        "LAYER 3 — MODEL TRAINING"
    )
    print("=" * 70)

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # ============================================================
    # LOAD DATA
    # ============================================================

    print()
    print(
        "[1] Loading preprocessed datasets..."
    )

    X_train = load_X(
        INPUT_DIR / "X_train_processed.csv",
        "X_train_processed",
    )

    X_validation = load_X(
        INPUT_DIR / "X_validation_processed.csv",
        "X_validation_processed",
    )

    X_test = load_X(
        INPUT_DIR / "X_test_processed.csv",
        "X_test_processed",
    )

    y_train = load_y(
        INPUT_DIR / "y_train.csv",
        "y_train",
    )

    y_validation = load_y(
        INPUT_DIR / "y_validation.csv",
        "y_validation",
    )

    y_test = load_y(
        INPUT_DIR / "y_test.csv",
        "y_test",
    )

    # ============================================================
    # SHAPE CHECK
    # ============================================================

    if (
        X_train.shape[1]
        != X_validation.shape[1]
        or
        X_train.shape[1]
        != X_test.shape[1]
    ):

        fail(
            "Train/validation/test processed feature "
            "dimensions do not match."
        )

    if len(X_train) != len(y_train):
        fail("Train X/y row count mismatch.")

    if len(X_validation) != len(y_validation):
        fail(
            "Validation X/y row count mismatch."
        )

    if len(X_test) != len(y_test):
        fail("Test X/y row count mismatch.")

    print(
        f"✓ X_train      : {X_train.shape}"
    )

    print(
        f"✓ X_validation : {X_validation.shape}"
    )

    print(
        f"✓ X_test       : {X_test.shape}"
    )

    print(
        f"✓ Training labels: "
        f"{y_train.value_counts().sort_index().to_dict()}"
    )

    print(
        f"✓ Validation labels: "
        f"{y_validation.value_counts().sort_index().to_dict()}"
    )

    print(
        f"✓ Test labels: "
        f"{y_test.value_counts().sort_index().to_dict()}"
    )

    # ============================================================
    # BASELINE WARNING
    # ============================================================

    print()
    print(
        "[2] Checking training-data limitations..."
    )

    training_feature_variances = (
        X_train.var(
            axis=0
        )
    )

    zero_variance_processed = (
        training_feature_variances[
            training_feature_variances == 0
        ]
    )

    if len(
        zero_variance_processed
    ):

        print(
            "⚠ Constant processed features detected:"
        )

        for feature in (
            zero_variance_processed.index
        ):

            print(
                f"  - {feature}"
            )

    else:

        print(
            "✓ No constant processed features."
        )

    print()
    print(
        "IMPORTANT:"
    )

    print(
        "This is the BASELINE model-training run."
    )

    print(
        "The earlier preprocessing step removed "
        "rename-related raw features because they "
        "were constant in the current training split."
    )

    print(
        "Do not treat this run as the final production model."
    )

    # ============================================================
    # BUILD MODELS
    # ============================================================

    print()
    print(
        "[3] Building candidate models..."
    )

    models = build_models()

    for model_name in models:

        print(
            f"✓ {model_name}"
        )

    if not XGBOOST_AVAILABLE:

        print()
        print(
            "⚠ XGBoost is not installed."
        )

        print(
            "XGBoost will be skipped."
        )

    # ============================================================
    # TRAIN MODELS
    # ============================================================

    print()
    print(
        "[4] Training candidate models..."
    )

    trained_models: Dict[
        str,
        Any,
    ] = {}

    validation_results: Dict[
        str,
        Dict[str, Any],
    ] = {}

    training_times: Dict[
        str,
        float,
    ] = {}

    for (
        model_name,
        model,
    ) in models.items():

        print()
        print(
            f"Training: {model_name}"
        )

        start_time = time.perf_counter()

        model.fit(
            X_train,
            y_train,
        )

        elapsed_ms = (
            time.perf_counter()
            - start_time
        ) * 1000

        training_times[
            model_name
        ] = elapsed_ms

        trained_models[
            model_name
        ] = model

        print(
            f"✓ Training complete "
            f"({elapsed_ms:.2f} ms)"
        )

    # ============================================================
    # VALIDATION
    # ============================================================

    print()
    print(
        "[5] Evaluating models on VALIDATION SET..."
    )

    for (
        model_name,
        model,
    ) in trained_models.items():

        if not hasattr(
            model,
            "predict_proba",
        ):

            print(
                f"⚠ {model_name} does not support "
                "predict_proba(). Skipping."
            )

            continue

        probabilities = (
            model.predict_proba(
                X_validation
            )[:, 1]
        )

        metrics = (
            evaluate_predictions(
                y_validation,
                probabilities,
                BASELINE_THRESHOLD,
            )
        )

        validation_results[
            model_name
        ] = metrics

        print_metrics(
            model_name,
            metrics,
        )

    # ============================================================
    # MODEL COMPARISON
    # ============================================================

    print()
    print(
        "=" * 70
    )

    print(
        "VALIDATION MODEL COMPARISON"
    )

    print(
        "=" * 70
    )

    comparison_rows = []

    for (
        model_name,
        metrics,
    ) in validation_results.items():

        comparison_rows.append(
            {
                "model": model_name,

                "accuracy":
                    metrics["accuracy"],

                "balanced_accuracy":
                    metrics[
                        "balanced_accuracy"
                    ],

                "precision":
                    metrics["precision"],

                "recall":
                    metrics["recall"],

                "f1":
                    metrics["f1"],

                "specificity":
                    metrics["specificity"],

                "false_positive_rate":
                    metrics[
                        "false_positive_rate"
                    ],

                "false_negative_rate":
                    metrics[
                        "false_negative_rate"
                    ],

                "roc_auc":
                    metrics["roc_auc"],

                "training_ms":
                    training_times[
                        model_name
                    ],
            }
        )

    comparison_df = pd.DataFrame(
        comparison_rows
    )

    if comparison_df.empty:

        fail(
            "No candidate model produced validation results."
        )

    print(
        comparison_df.to_string(
            index=False,
            float_format=lambda value:
                f"{value:.4f}",
        )
    )

    comparison_path = (
        OUTPUT_DIR
        / "validation_model_comparison.csv"
    )

    comparison_df.to_csv(
        comparison_path,
        index=False,
    )

    print()
    print(
        f"✓ Saved comparison:\n"
        f"{comparison_path}"
    )

    # ============================================================
    # BASELINE MODEL SELECTION
    # ============================================================
    #
    # For this FIRST run only, choose primarily by F1 and then
    # balanced accuracy.
    #
    # This is not the final operating threshold selection.
    #
    # ============================================================

    ranked = sorted(
        validation_results.items(),
        key=lambda item: (
            item[1]["f1"],
            item[1]["balanced_accuracy"],
            item[1]["precision"],
            item[1]["recall"],
        ),
        reverse=True,
    )

    best_model_name = ranked[0][0]

    best_model = trained_models[
        best_model_name
    ]

    best_validation_metrics = (
        validation_results[
            best_model_name
        ]
    )

    print()
    print(
        "=" * 70
    )

    print(
        "BASELINE MODEL SELECTION"
    )

    print(
        "=" * 70
    )

    print(
        f"Selected baseline: "
        f"{best_model_name}"
    )

    print(
        f"Validation F1: "
        f"{best_validation_metrics['f1'] * 100:.2f}%"
    )

    print(
        f"Validation FPR: "
        f"{best_validation_metrics['false_positive_rate'] * 100:.2f}%"
    )

    print(
        f"Validation Recall: "
        f"{best_validation_metrics['recall'] * 100:.2f}%"
    )

    print()
    print(
        "This is NOT the final model-selection decision."
    )

    print(
        "Probability-threshold optimization and "
        "the corrected training split are still required."
    )

    # ============================================================
    # SAVE BASELINE MODEL
    # ============================================================

    baseline_model_path = (
        MODEL_DIR
        / "layer3_baseline_model.joblib"
    )

    joblib.dump(
        best_model,
        baseline_model_path,
    )

    print()
    print(
        f"✓ Baseline model saved:\n"
        f"{baseline_model_path}"
    )

    # ============================================================
    # SAVE TRAINING METADATA
    # ============================================================

    metadata = {

        "stage": "layer3_baseline_training",

        "model_type": best_model_name,

        "input_processed_feature_count":
            int(
                X_train.shape[1]
            ),

        "train_rows":
            int(
                len(X_train)
            ),

        "validation_rows":
            int(
                len(X_validation)
            ),

        "test_rows":
            int(
                len(X_test)
            ),

        "train_class_counts": {
            str(label): int(count)
            for label, count
            in y_train.value_counts().items()
        },

        "validation_class_counts": {
            str(label): int(count)
            for label, count
            in y_validation.value_counts().items()
        },

        "test_class_counts": {
            str(label): int(count)
            for label, count
            in y_test.value_counts().items()
        },

        "baseline_threshold":
            BASELINE_THRESHOLD,

        "validation_metrics":
            best_validation_metrics,

        "all_model_metrics":
            validation_results,

        "training_times_ms":
            training_times,

        "xgboost_available":
            XGBOOST_AVAILABLE,

        "warning":
            (
                "Baseline only. Rename-related runtime "
                "features were constant in the current "
                "training split and were removed during "
                "preprocessing. The split should be "
                "corrected before production model "
                "selection."
            ),
    }

    metadata_path = (
        OUTPUT_DIR
        / "baseline_training_metadata.json"
    )

    save_json(
        metadata_path,
        metadata,
    )

    print(
        f"✓ Training metadata saved:\n"
        f"{metadata_path}"
    )

    # ============================================================
    # FINAL
    # ============================================================

    print()
    print("=" * 70)

    print(
        "LAYER 3 BASELINE MODEL TRAINING COMPLETE"
    )

    print("=" * 70)

    print()
    print(
        "Next required work:"
    )

    print(
        "1. Inspect validation comparison."
    )

    print(
        "2. Fix the training split so rename behavior "
        "is learnable."
    )

    print(
        "3. Re-run preprocessing."
    )

    print(
        "4. Retrain candidate models."
    )

    print(
        "5. Optimize ransomware probability threshold."
    )

    print(
        "6. Only then evaluate the final test set."
    )

    print("=" * 70)


if __name__ == "__main__":
    main()