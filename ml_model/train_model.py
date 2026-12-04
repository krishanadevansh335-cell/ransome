"""
MLRan Model Training Pipeline
================================

Trains a Random Forest classifier using the preprocessed
MLRan ransomware detection dataset.

Input:
    ml_model/processed/X_train.csv
    ml_model/processed/X_test.csv
    ml_model/processed/y_train.csv
    ml_model/processed/y_test.csv
    ml_model/processed/feature_names.txt

Output:
    ml_model/models/mlran_random_forest.joblib
    ml_model/models/feature_importance.csv
"""

from pathlib import Path
import sys
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

PROCESSED_DIR = BASE_DIR / "processed"
MODELS_DIR = BASE_DIR / "models"

X_TRAIN_PATH = PROCESSED_DIR / "X_train.csv"
X_TEST_PATH = PROCESSED_DIR / "X_test.csv"
Y_TRAIN_PATH = PROCESSED_DIR / "y_train.csv"
Y_TEST_PATH = PROCESSED_DIR / "y_test.csv"

FEATURE_NAMES_PATH = PROCESSED_DIR / "feature_names.txt"

MODEL_PATH = MODELS_DIR / "mlran_random_forest.joblib"
IMPORTANCE_PATH = MODELS_DIR / "feature_importance.csv"

EXPECTED_FEATURES = 483
RANDOM_STATE = 42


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
        print(f"ERROR: Required file not found:")
        print(f"       {path}")
        sys.exit(1)


# ============================================================
# MAIN
# ============================================================

def main():

    print_section("MLRan MODEL TRAINING PIPELINE")

    # --------------------------------------------------------
    # 1. CHECK INPUT FILES
    # --------------------------------------------------------

    print("\n[1] Checking processed dataset files...")

    required_files = [
        X_TRAIN_PATH,
        X_TEST_PATH,
        Y_TRAIN_PATH,
        Y_TEST_PATH,
        FEATURE_NAMES_PATH,
    ]

    for file_path in required_files:
        check_file(file_path)
        print(f"✓ Found: {file_path.name}")

    print("✓ All required files found.")

    # --------------------------------------------------------
    # 2. LOAD DATASETS
    # --------------------------------------------------------

    print("\n[2] Loading processed datasets...")

    try:
        X_train = pd.read_csv(X_TRAIN_PATH)
        X_test = pd.read_csv(X_TEST_PATH)

        y_train = pd.read_csv(Y_TRAIN_PATH).squeeze("columns")
        y_test = pd.read_csv(Y_TEST_PATH).squeeze("columns")

    except Exception as e:
        print("\nERROR while loading datasets:")
        print(e)
        sys.exit(1)

    print("✓ Training features loaded.")
    print("✓ Testing features loaded.")
    print("✓ Training target loaded.")
    print("✓ Testing target loaded.")

    # --------------------------------------------------------
    # 3. BASIC DATA VALIDATION
    # --------------------------------------------------------

    print_section("[3] DATA VALIDATION")

    print(f"\nTraining samples : {len(X_train)}")
    print(f"Testing samples  : {len(X_test)}")
    print(f"Training features: {X_train.shape[1]}")
    print(f"Testing features : {X_test.shape[1]}")

    if X_train.shape[1] != EXPECTED_FEATURES:
        print(
            f"\nERROR: Expected {EXPECTED_FEATURES} features, "
            f"but training data contains {X_train.shape[1]}."
        )
        sys.exit(1)

    if X_test.shape[1] != EXPECTED_FEATURES:
        print(
            f"\nERROR: Expected {EXPECTED_FEATURES} features, "
            f"but testing data contains {X_test.shape[1]}."
        )
        sys.exit(1)

    print(f"✓ Exactly {EXPECTED_FEATURES} behavioral features detected.")

    # Check feature names
    if list(X_train.columns) != list(X_test.columns):
        print("\nERROR: Training and testing feature columns do not match.")
        sys.exit(1)

    print("✓ Train/test feature columns match exactly.")

    # --------------------------------------------------------
    # 4. CHECK TARGET
    # --------------------------------------------------------

    print("\n[4] Checking target...")

    train_targets = sorted(y_train.unique().tolist())
    test_targets = sorted(y_test.unique().tolist())

    print(f"Training target values: {train_targets}")
    print(f"Testing target values : {test_targets}")

    expected_targets = [0, 1]

    if train_targets != expected_targets:
        print(
            f"\nERROR: Expected training targets {expected_targets}, "
            f"found {train_targets}."
        )
        sys.exit(1)

    if test_targets != expected_targets:
        print(
            f"\nERROR: Expected testing targets {expected_targets}, "
            f"found {test_targets}."
        )
        sys.exit(1)

    print("✓ Binary ransomware target confirmed.")

    print("\nTarget meaning:")
    print("  0 = Goodware")
    print("  1 = Ransomware")

    # --------------------------------------------------------
    # 5. CHECK FEATURE VALUES
    # --------------------------------------------------------

    print("\n[5] Checking behavioral feature values...")

    train_values = np.unique(X_train.values)
    test_values = np.unique(X_test.values)

    print(f"Training feature values: {train_values}")
    print(f"Testing feature values : {test_values}")

    allowed_values = {0, 1}

    if not set(train_values).issubset(allowed_values):
        print("\nERROR: Training features contain values other than 0/1.")
        sys.exit(1)

    if not set(test_values).issubset(allowed_values):
        print("\nERROR: Testing features contain values other than 0/1.")
        sys.exit(1)

    print("✓ All behavioral features are binary (0/1).")

    # --------------------------------------------------------
    # 6. CHECK MISSING VALUES
    # --------------------------------------------------------

    print("\n[6] Checking missing values...")

    train_missing = X_train.isnull().sum().sum()
    test_missing = X_test.isnull().sum().sum()

    print(f"Training missing values: {train_missing}")
    print(f"Testing missing values : {test_missing}")

    if train_missing > 0 or test_missing > 0:
        print("\nERROR: Missing values detected.")
        sys.exit(1)

    print("✓ No missing feature values.")

    # --------------------------------------------------------
    # 7. TARGET DISTRIBUTION
    # --------------------------------------------------------

    print("\n[7] Target distribution...")

    print("\nTraining:")
    print(y_train.value_counts().sort_index())

    print("\nTesting:")
    print(y_test.value_counts().sort_index())

    # --------------------------------------------------------
    # 8. CREATE MODEL
    # --------------------------------------------------------

    print_section("[8] CREATING RANDOM FOREST MODEL")

    print("\nModel configuration:")

    print("  Algorithm       : Random Forest")
    print("  Number of trees : 500")
    print("  Random state    : 42")
    print("  n_jobs          : -1")
    print("  Class weight    : balanced")

    model = RandomForestClassifier(
        n_estimators=500,
        random_state=RANDOM_STATE,
        n_jobs=-1,
        class_weight="balanced",
        max_features="sqrt",
        bootstrap=True,
    )

    print("\n✓ Random Forest model created.")

    # --------------------------------------------------------
    # 9. TRAIN MODEL
    # --------------------------------------------------------

    print_section("[9] TRAINING MODEL")

    print("\nTraining started...")

    start_time = time.time()

    model.fit(X_train, y_train)

    training_time = time.time() - start_time

    print("\n✓ Training completed.")

    print(f"Training time: {training_time:.2f} seconds")

    # --------------------------------------------------------
    # 10. PREDICTIONS
    # --------------------------------------------------------

    print_section("[10] GENERATING TEST PREDICTIONS")

    print("\nRunning predictions on the untouched test dataset...")

    start_time = time.time()

    y_pred = model.predict(X_test)

    prediction_time = time.time() - start_time

    print("✓ Predictions generated.")
    print(f"Prediction time: {prediction_time:.4f} seconds")

    # --------------------------------------------------------
    # 11. EVALUATION
    # --------------------------------------------------------

    print_section("[11] MODEL EVALUATION")

    accuracy = accuracy_score(y_test, y_pred)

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

    print("\nPrimary ransomware detection metrics:")

    print(f"Accuracy : {accuracy:.4f} ({accuracy * 100:.2f}%)")
    print(f"Precision: {precision:.4f} ({precision * 100:.2f}%)")
    print(f"Recall   : {recall:.4f} ({recall * 100:.2f}%)")
    print(f"F1 Score : {f1:.4f} ({f1 * 100:.2f}%)")

    # --------------------------------------------------------
    # 12. CONFUSION MATRIX
    # --------------------------------------------------------

    print("\n[12] CONFUSION MATRIX")

    cm = confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1],
    )

    print("\n                    Predicted")
    print("                  Goodware  Ransomware")
    print(
        f"Actual Goodware    {cm[0][0]:6d}     {cm[0][1]:6d}"
    )
    print(
        f"Actual Ransomware  {cm[1][0]:6d}     {cm[1][1]:6d}"
    )

    tn, fp, fn, tp = cm.ravel()

    print("\nInterpretation:")
    print(f"  True Negatives  : {tn}")
    print(f"  False Positives : {fp}")
    print(f"  False Negatives : {fn}")
    print(f"  True Positives  : {tp}")

    # --------------------------------------------------------
    # 13. CLASSIFICATION REPORT
    # --------------------------------------------------------

    print("\n[13] CLASSIFICATION REPORT")

    report = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Goodware", "Ransomware"],
        digits=4,
        zero_division=0,
    )

    print()
    print(report)

    # --------------------------------------------------------
    # 14. FEATURE IMPORTANCE
    # --------------------------------------------------------

    print_section("[14] FEATURE IMPORTANCE")

    feature_names = list(X_train.columns)

    importances = model.feature_importances_

    feature_importance_df = pd.DataFrame(
        {
            "feature": feature_names,
            "importance": importances,
        }
    )

    feature_importance_df = feature_importance_df.sort_values(
        by="importance",
        ascending=False,
    ).reset_index(drop=True)

    print("\nTop 20 most important behavioral features:")

    print(
        feature_importance_df.head(20).to_string(index=False)
    )

    # --------------------------------------------------------
    # 15. SAVE MODEL
    # --------------------------------------------------------

    print_section("[15] SAVING MODEL")

    MODELS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    joblib.dump(
        model,
        MODEL_PATH,
    )

    print(f"✓ Model saved:")
    print(f"  {MODEL_PATH}")

    # --------------------------------------------------------
    # 16. SAVE FEATURE IMPORTANCE
    # --------------------------------------------------------

    feature_importance_df.to_csv(
        IMPORTANCE_PATH,
        index=False,
    )

    print("\n✓ Feature importance saved:")
    print(f"  {IMPORTANCE_PATH}")

    # --------------------------------------------------------
    # 17. FINAL SUMMARY
    # --------------------------------------------------------

    print_section("TRAINING COMPLETE")

    print("\nDataset:")
    print(f"  Training samples : {len(X_train)}")
    print(f"  Testing samples  : {len(X_test)}")
    print(f"  Features         : {X_train.shape[1]}")

    print("\nModel:")
    print("  Random Forest")
    print("  Trees: 500")

    print("\nRansomware detection performance:")
    print(f"  Accuracy : {accuracy * 100:.2f}%")
    print(f"  Precision: {precision * 100:.2f}%")
    print(f"  Recall   : {recall * 100:.2f}%")
    print(f"  F1 Score : {f1 * 100:.2f}%")

    print("\nSaved files:")
    print(f"  Model:")
    print(f"    {MODEL_PATH}")

    print(f"\n  Feature importance:")
    print(f"    {IMPORTANCE_PATH}")

    print("\nNext stage:")
    print("  Run evaluate_model.py for detailed evaluation.")
    print("  Then build predict_test.py for inference.")

    print("\n" + "=" * 70)


if __name__ == "__main__":
    main()


