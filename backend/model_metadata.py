from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent

LAYER3_METADATA_PATH = (
    PROJECT_ROOT
    / "ml_model"
    / "models"
    / "layer3_metadata.json"
)

VALIDATION_COMPARISON_PATH = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer3_training"
    / "validation_model_comparison.csv"
)


def _pct(value: Any) -> float:
    """Convert stored 0-1 metric to percentage."""
    try:
        return round(float(value) * 100.0, 2)
    except (TypeError, ValueError):
        return 0.0


def load_model_metadata() -> dict:
    # =========================================================
    # DEPLOYED / LOCKED RANDOM FOREST
    # =========================================================

    with LAYER3_METADATA_PATH.open(
        "r",
        encoding="utf-8",
    ) as handle:
        metadata = json.load(handle)

    performance = metadata["final_test_performance"]

    deployed_model = {
        "name": metadata["model"]["type"],
        "version": metadata["artifact_version"],
        "status": metadata["status"],

        "threshold": float(
            metadata["decision"]["threshold"]
        ),

        "feature_count": int(
            metadata["runtime_input"]["feature_count"]
        ),

        "test_samples": int(
            metadata["development_dataset"][
                "final_test_samples"
            ]
        ),

        "metrics": {
            "accuracy": _pct(
                performance["accuracy"]
            ),
            "balanced_accuracy": _pct(
                performance["balanced_accuracy"]
            ),
            "precision": _pct(
                performance["precision"]
            ),
            "recall": _pct(
                performance["recall"]
            ),
            "f1": _pct(
                performance["f1"]
            ),
            "specificity": _pct(
                performance["specificity"]
            ),
            "false_positive_rate": _pct(
                performance["false_positive_rate"]
            ),
            "false_negative_rate": _pct(
                performance["false_negative_rate"]
            ),
            "roc_auc": float(
                performance["roc_auc"]
            ),
        },

        "confusion_matrix": metadata[
            "final_confusion_matrix"
        ],

        "evaluation": {
            "type": "final_test",
            "untouched_test_set": True,
            "used_for_training": metadata[
                "test_integrity"
            ]["used_for_training"],
            "used_for_threshold_tuning": metadata[
                "test_integrity"
            ]["used_for_threshold_tuning"],
        },
    }

    # =========================================================
    # DEVELOPMENT MODEL COMPARISON
    # =========================================================

    evaluated_models = []

    with VALIDATION_COMPARISON_PATH.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as handle:
        reader = csv.DictReader(handle)

        for row in reader:
            evaluated_models.append(
                {
                    "key": row["model"],
                    "name": {
                        "random_forest":
                            "Random Forest",
                        "logistic_regression":
                            "Logistic Regression",
                        "xgboost":
                            "XGBoost",
                    }.get(
                        row["model"],
                        row["model"],
                    ),

                    "evaluation": {
                        "type":
                            "baseline_validation",
                        "samples": 70,
                    },

                    "metrics": {
                        "accuracy":
                            _pct(row["accuracy"]),
                        "balanced_accuracy":
                            _pct(
                                row[
                                    "balanced_accuracy"
                                ]
                            ),
                        "precision":
                            _pct(row["precision"]),
                        "recall":
                            _pct(row["recall"]),
                        "f1":
                            _pct(row["f1"]),
                        "specificity":
                            _pct(
                                row["specificity"]
                            ),
                        "false_positive_rate":
                            _pct(
                                row[
                                    "false_positive_rate"
                                ]
                            ),
                        "false_negative_rate":
                            _pct(
                                row[
                                    "false_negative_rate"
                                ]
                            ),
                        "roc_auc":
                            round(
                                float(row["roc_auc"]),
                                4,
                            ),
                    },

                    "training_ms": round(
                        float(row["training_ms"]),
                        2,
                    ),
                }
            )

    return {
        "deployed_model": deployed_model,
        "evaluated_models": evaluated_models,
        "source": {
            "deployed":
                "ml_model/models/layer3_metadata.json",
            "comparison":
                "ml_model/processed/layer3_training/"
                "validation_model_comparison.csv",
        },
    }


MODEL_METADATA = load_model_metadata()