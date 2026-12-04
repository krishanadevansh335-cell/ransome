
"""
MLRan Model Evaluation Pipeline
================================

Evaluates the trained MLRan Random Forest model on the
untouched MLRan test dataset.

Input:
    ml_model/processed/X_test.csv
    ml_model/processed/y_test.csv
    ml_model/models/mlran_random_forest.joblib
    ml_model/processed/feature_names.txt

Output:
    ml_model/evaluation/evaluation_results.txt
    ml_model/evaluation/confusion_matrix.csv
    ml_model/evaluation/predictions.csv
    ml_model/evaluation/feature_importance.csv
    ml_model/evaluation/roc_curve.csv
    ml_model/evaluation/precision_recall_curve.csv
    ml_model/evaluation/roc_curve.png
    ml_model/evaluation/precision_recall_curve.png
"""

from pathlib import Path
import sys
import time

import joblib
import numpy as np
import pandas as pd

import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
    roc_curve,
    precision_recall_curve,
    average_precision_score,
)


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

PROCESSED_DIR = BASE_DIR / "processed"
MODELS_DIR = BASE_DIR / "models"
EVALUATION_DIR = BASE_DIR / "evaluation"

X_TEST_PATH = PROCESSED_DIR / "X_test.csv"
Y_TEST_PATH = PROCESSED_DIR / "y_test.csv"

MODEL_PATH = MODELS_DIR / "mlran_random_forest.joblib"

FEATURE_NAMES_PATH = PROCESSED_DIR / "feature_names.txt"

EXPECTED_FEATURES = 483


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def print_section(title):
    print()
    print("=" * 70)
    print(title)
    print("=" * 70)


def check_file(path):
    if not path.exists():
        print()
        print("ERROR: Required file not found:")
        print(path)
        sys.exit(1)


# ============================================================
# MAIN
# ============================================================

def main():

    print_section("MLRan MODEL EVALUATION")

    # --------------------------------------------------------
    # 1. CHECK FILES
    # --------------------------------------------------------

    print("\n[1] Checking required files...")

    required_files = [
        X_TEST_PATH,
        Y_TEST_PATH,
        MODEL_PATH,
        FEATURE_NAMES_PATH,
    ]

    for file_path in required_files:
        check_file(file_path)
        print(f"✓ Found: {file_path.name}")

    print("✓ All required files found.")

    # --------------------------------------------------------
    # 2. CREATE EVALUATION DIRECTORY
    # --------------------------------------------------------

    print("\n[2] Preparing evaluation directory...")

    EVALUATION_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    print(f"✓ Evaluation directory ready:")
    print(f"  {EVALUATION_DIR}")

    # --------------------------------------------------------
    # 3. LOAD TEST DATA
    # --------------------------------------------------------

    print_section("[3] LOADING TEST DATA")

    try:
        X_test = pd.read_csv(X_TEST_PATH)
        y_test = pd.read_csv(Y_TEST_PATH).squeeze("columns")

    except Exception as e:
        print("\nERROR while loading test data:")
        print(e)
        sys.exit(1)

    print("✓ Test features loaded.")
    print("✓ Test target loaded.")

    print(f"\nTest samples : {len(X_test)}")
    print(f"Test features: {X_test.shape[1]}")

    # --------------------------------------------------------
    # 4. VALIDATE TEST DATA
    # --------------------------------------------------------

    print_section("[4] VALIDATING TEST DATA")

    if X_test.shape[1] != EXPECTED_FEATURES:
        print(
            f"\nERROR: Expected {EXPECTED_FEATURES} features, "
            f"found {X_test.shape[1]}."
        )
        sys.exit(1)

    print(f"✓ Exactly {EXPECTED_FEATURES} features detected.")

    target_values = sorted(y_test.unique().tolist())

    print(f"Target values: {target_values}")

    if target_values != [0, 1]:
        print("\nERROR: Expected binary target values [0, 1].")
        sys.exit(1)

    print("✓ Binary target confirmed.")

    missing_values = X_test.isnull().sum().sum()

    if missing_values != 0:
        print(
            f"\nERROR: Test dataset contains "
            f"{missing_values} missing values."
        )
        sys.exit(1)

    print("✓ No missing values detected.")

    # --------------------------------------------------------
    # 5. LOAD MODEL
    # --------------------------------------------------------

    print_section("[5] LOADING TRAINED MODEL")

    try:
        model = joblib.load(MODEL_PATH)

    except Exception as e:
        print("\nERROR while loading model:")
        print(e)
        sys.exit(1)

    print("✓ Model loaded successfully.")

    print(f"\nModel type: {type(model).__name__}")

    if hasattr(model, "n_estimators"):
        print(f"Number of trees: {model.n_estimators}")

    # --------------------------------------------------------
    # 6. CHECK MODEL FEATURE COUNT
    # --------------------------------------------------------

    print("\n[6] Checking model feature compatibility...")

    if hasattr(model, "n_features_in_"):

        print(
            f"Model expects : {model.n_features_in_} features"
        )

        print(
            f"Test contains : {X_test.shape[1]} features"
        )

        if model.n_features_in_ != X_test.shape[1]:
            print(
                "\nERROR: Model and test feature counts do not match."
            )
            sys.exit(1)

    print("✓ Model and test dataset are compatible.")

    # --------------------------------------------------------
    # 7. GENERATE PREDICTIONS
    # --------------------------------------------------------

    print_section("[7] GENERATING PREDICTIONS")

    print("\nGenerating class predictions...")

    start_time = time.time()

    y_pred = model.predict(X_test)

    prediction_time = time.time() - start_time

    print("✓ Class predictions generated.")

    print(f"Prediction time: {prediction_time:.4f} seconds")

    # --------------------------------------------------------
    # 8. GENERATE PROBABILITIES
    # --------------------------------------------------------

    print("\nGenerating prediction probabilities...")

    if not hasattr(model, "predict_proba"):
        print(
            "\nERROR: Model does not support probability predictions."
        )
        sys.exit(1)

    y_proba = model.predict_proba(X_test)[:, 1]

    print("✓ Prediction probabilities generated.")

    # --------------------------------------------------------
    # 9. BASIC METRICS
    # --------------------------------------------------------

    print_section("[8] CLASSIFICATION METRICS")

    accuracy = accuracy_score(
        y_test,
        y_pred,
    )

    precision = precision_score(
        y_test,
        y_pred,
        pos_label=1,
        zero_division=0,
    )

    recall = recall_score(
        y_test,
        y_pred,
        pos_label=1,
        zero_division=0,
    )

    f1 = f1_score(
        y_test,
        y_pred,
        pos_label=1,
        zero_division=0,
    )

    roc_auc = roc_auc_score(
        y_test,
        y_proba,
    )

    average_precision = average_precision_score(
        y_test,
        y_proba,
    )

    print(f"\nAccuracy : {accuracy:.4f} ({accuracy * 100:.2f}%)")
    print(f"Precision: {precision:.4f} ({precision * 100:.2f}%)")
    print(f"Recall   : {recall:.4f} ({recall * 100:.2f}%)")
    print(f"F1 Score : {f1:.4f} ({f1 * 100:.2f}%)")
    print(f"ROC-AUC  : {roc_auc:.4f}")
    print(
        f"Average Precision: {average_precision:.4f}"
    )

    # --------------------------------------------------------
    # 10. CONFUSION MATRIX
    # --------------------------------------------------------

    print_section("[9] CONFUSION MATRIX")

    cm = confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1],
    )

    tn, fp, fn, tp = cm.ravel()

    print()
    print("                    Predicted")
    print("                  Goodware  Ransomware")
    print(
        f"Actual Goodware    {tn:6d}     {fp:6d}"
    )
    print(
        f"Actual Ransomware  {fn:6d}     {tp:6d}"
    )

    print("\nConfusion matrix values:")
    print(f"True Negatives  : {tn}")
    print(f"False Positives : {fp}")
    print(f"False Negatives : {fn}")
    print(f"True Positives  : {tp}")

    # --------------------------------------------------------
    # 11. SECURITY-RELEVANT METRICS
    # --------------------------------------------------------

    print_section("[10] SECURITY-RELEVANT METRICS")

    # Specificity = TN / (TN + FP)
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0

    # False Positive Rate = FP / (FP + TN)
    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0
    )

    # False Negative Rate = FN / (FN + TP)
    false_negative_rate = (
        fn / (fn + tp)
        if (fn + tp) > 0
        else 0
    )

    # Miss rate is equivalent to false negative rate
    miss_rate = false_negative_rate

    print(
        f"Specificity        : {specificity:.4f} "
        f"({specificity * 100:.2f}%)"
    )

    print(
        f"False Positive Rate: {false_positive_rate:.4f} "
        f"({false_positive_rate * 100:.2f}%)"
    )

    print(
        f"False Negative Rate: {false_negative_rate:.4f} "
        f"({false_negative_rate * 100:.2f}%)"
    )

    print(
        f"Ransomware Miss Rate: {miss_rate:.4f} "
        f"({miss_rate * 100:.2f}%)"
    )

    # --------------------------------------------------------
    # 12. CLASSIFICATION REPORT
    # --------------------------------------------------------

    print_section("[11] CLASSIFICATION REPORT")

    classification_report_text = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=[
            "Goodware",
            "Ransomware",
        ],
        digits=4,
        zero_division=0,
    )

    print()
    print(classification_report_text)

    # --------------------------------------------------------
    # 13. ROC CURVE
    # --------------------------------------------------------

    print_section("[12] ROC CURVE")

    fpr, tpr, roc_thresholds = roc_curve(
        y_test,
        y_proba,
    )

    print(f"ROC-AUC: {roc_auc:.4f}")
    print(f"ROC points: {len(fpr)}")

    roc_curve_df = pd.DataFrame(
        {
            "false_positive_rate": fpr,
            "true_positive_rate": tpr,
            "threshold": roc_thresholds,
        }
    )

    roc_csv_path = EVALUATION_DIR / "roc_curve.csv"

    roc_curve_df.to_csv(
        roc_csv_path,
        index=False,
    )

    print(f"✓ ROC curve data saved:")
    print(f"  {roc_csv_path}")

    # --------------------------------------------------------
    # 14. PLOT ROC CURVE
    # --------------------------------------------------------

    roc_plot_path = EVALUATION_DIR / "roc_curve.png"

    plt.figure(figsize=(8, 6))

    plt.plot(
        fpr,
        tpr,
        label=f"Random Forest (AUC = {roc_auc:.4f})",
    )

    plt.plot(
        [0, 1],
        [0, 1],
        linestyle="--",
        label="Random classifier",
    )

    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("MLRan Random Forest - ROC Curve")
    plt.legend()
    plt.grid(True)
    plt.tight_layout()

    plt.savefig(
        roc_plot_path,
        dpi=300,
    )

    plt.close()

    print(f"✓ ROC curve plot saved:")
    print(f"  {roc_plot_path}")

    # --------------------------------------------------------
    # 15. PRECISION-RECALL CURVE
    # --------------------------------------------------------

    print_section("[13] PRECISION-RECALL CURVE")

    pr_precision, pr_recall, pr_thresholds = precision_recall_curve(
        y_test,
        y_proba,
    )

    pr_curve_df = pd.DataFrame(
        {
            "precision": pr_precision,
            "recall": pr_recall,
        }
    )

    pr_csv_path = (
        EVALUATION_DIR / "precision_recall_curve.csv"
    )

    pr_curve_df.to_csv(
        pr_csv_path,
        index=False,
    )

    print(
        f"✓ Precision-recall curve data saved:"
    )
    print(f"  {pr_csv_path}")

    print(
        f"Average Precision: {average_precision:.4f}"
    )

    # --------------------------------------------------------
    # 16. PLOT PRECISION-RECALL CURVE
    # --------------------------------------------------------

    pr_plot_path = (
        EVALUATION_DIR / "precision_recall_curve.png"
    )

    plt.figure(figsize=(8, 6))

    plt.plot(
        pr_recall,
        pr_precision,
        label=f"Random Forest (AP = {average_precision:.4f})",
    )

    plt.xlabel("Recall")
    plt.ylabel("Precision")
    plt.title(
        "MLRan Random Forest - "
        "Precision-Recall Curve"
    )

    plt.legend()
    plt.grid(True)
    plt.tight_layout()

    plt.savefig(
        pr_plot_path,
        dpi=300,
    )

    plt.close()

    print(
        f"✓ Precision-recall curve plot saved:"
    )
    print(f"  {pr_plot_path}")

    # --------------------------------------------------------
    # 17. FEATURE IMPORTANCE
    # --------------------------------------------------------

    print_section("[14] FEATURE IMPORTANCE")

    if not hasattr(model, "feature_importances_"):

        print(
            "Model does not provide feature importance."
        )

    else:

        feature_names = list(X_test.columns)

        importances = model.feature_importances_

        feature_importance_df = pd.DataFrame(
            {
                "feature": feature_names,
                "importance": importances,
            }
        )

        feature_importance_df = (
            feature_importance_df
            .sort_values(
                by="importance",
                ascending=False,
            )
            .reset_index(drop=True)
        )

        feature_importance_df.insert(
            0,
            "rank",
            range(
                1,
                len(feature_importance_df) + 1,
            ),
        )

        print("\nTop 30 behavioral features:")

        print(
            feature_importance_df
            .head(30)
            .to_string(index=False)
        )

        feature_importance_path = (
            EVALUATION_DIR /
            "feature_importance.csv"
        )

        feature_importance_df.to_csv(
            feature_importance_path,
            index=False,
        )

        print(
            f"\n✓ Feature importance saved:"
        )
        print(f"  {feature_importance_path}")

    # --------------------------------------------------------
    # 18. SAVE PREDICTIONS
    # --------------------------------------------------------

    print_section("[15] SAVING PREDICTIONS")

    predictions_df = pd.DataFrame(
        {
            "actual": y_test.values,
            "predicted": y_pred,
            "ransomware_probability": y_proba,
        }
    )

    predictions_path = (
        EVALUATION_DIR / "predictions.csv"
    )

    predictions_df.to_csv(
        predictions_path,
        index=False,
    )

    print("✓ Test predictions saved:")
    print(f"  {predictions_path}")

    # --------------------------------------------------------
    # 19. SAVE CONFUSION MATRIX
    # --------------------------------------------------------

    confusion_matrix_df = pd.DataFrame(
        cm,
        index=[
            "Actual_Goodware",
            "Actual_Ransomware",
        ],
        columns=[
            "Predicted_Goodware",
            "Predicted_Ransomware",
        ],
    )

    confusion_matrix_path = (
        EVALUATION_DIR / "confusion_matrix.csv"
    )

    confusion_matrix_df.to_csv(
        confusion_matrix_path
    )

    print("\n✓ Confusion matrix saved:")
    print(f"  {confusion_matrix_path}")

    # --------------------------------------------------------
    # 20. SAVE COMPLETE RESULTS
    # --------------------------------------------------------

    print_section("[16] SAVING EVALUATION REPORT")

    evaluation_report = f"""
MLRan RANDOM FOREST EVALUATION REPORT
======================================

Dataset
-------
Test samples              : {len(X_test)}
Behavioral features       : {X_test.shape[1]}

Target
------
0 = Goodware
1 = Ransomware

Model
-----
Algorithm                 : Random Forest
Number of trees           : {getattr(model, "n_estimators", "N/A")}

Classification Metrics
----------------------
Accuracy                  : {accuracy:.6f}
Precision                 : {precision:.6f}
Recall                    : {recall:.6f}
F1 Score                  : {f1:.6f}
ROC-AUC                   : {roc_auc:.6f}
Average Precision         : {average_precision:.6f}

Security Metrics
----------------
Specificity               : {specificity:.6f}
False Positive Rate       : {false_positive_rate:.6f}
False Negative Rate       : {false_negative_rate:.6f}
Miss Rate                 : {miss_rate:.6f}

Confusion Matrix
----------------
True Negatives            : {tn}
False Positives           : {fp}
False Negatives           : {fn}
True Positives             : {tp}

Classification Report
---------------------
{classification_report_text}
"""

    report_path = (
        EVALUATION_DIR / "evaluation_results.txt"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8",
    ) as file:

        file.write(
            evaluation_report.strip()
        )

    print("✓ Complete evaluation report saved:")
    print(f"  {report_path}")

    # --------------------------------------------------------
    # 21. FINAL SUMMARY
    # --------------------------------------------------------

    print_section("EVALUATION COMPLETE")

    print("\nMLRan Random Forest baseline:")

    print(
        f"  Accuracy : {accuracy * 100:.2f}%"
    )

    print(
        f"  Precision: {precision * 100:.2f}%"
    )

    print(
        f"  Recall   : {recall * 100:.2f}%"
    )

    print(
        f"  F1 Score : {f1 * 100:.2f}%"
    )

    print(
        f"  ROC-AUC  : {roc_auc:.4f}"
    )

    print(
        f"  Specificity: {specificity * 100:.2f}%"
    )

    print("\nRansomware detection:")

    print(
        f"  Detected ransomware : {tp}"
    )

    print(
        f"  Missed ransomware   : {fn}"
    )

    print(
        f"  False alarms        : {fp}"
    )

    print("\nEvaluation files created:")

    print(
        f"  {EVALUATION_DIR / 'evaluation_results.txt'}"
    )

    print(
        f"  {EVALUATION_DIR / 'confusion_matrix.csv'}"
    )

    print(
        f"  {EVALUATION_DIR / 'predictions.csv'}"
    )

    print(
        f"  {EVALUATION_DIR / 'feature_importance.csv'}"
    )

    print(
        f"  {EVALUATION_DIR / 'roc_curve.csv'}"
    )

    print(
        f"  {EVALUATION_DIR / 'roc_curve.png'}"
    )

    print(
        f"  {EVALUATION_DIR / 'precision_recall_curve.csv'}"
    )

    print(
        f"  {EVALUATION_DIR / 'precision_recall_curve.png'}"
    )

    print("\nNext stage:")
    print("  Analyze the evaluation results.")
    print("  Map top MLRan feature IDs to their API meanings.")
    print("  Then compare additional ML models against this baseline.")

    print("\n" + "=" * 70)


if __name__ == "__main__":
    main()

