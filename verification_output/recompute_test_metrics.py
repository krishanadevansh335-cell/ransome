# Re-evaluate the saved model on the test set right now into verification_output/
import json
import joblib
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, precision_score,
    recall_score, f1_score, roc_auc_score, confusion_matrix
)

# Load test data
X_test = pd.read_csv("ml_model/processed/layer3_prepared/X_test_processed.csv")
y_test = pd.read_csv("ml_model/processed/layer3_prepared/y_test.csv").squeeze("columns")

# Load model
model = joblib.load("ml_model/models/layer3_model.joblib")

# Predict probabilities
probas = model.predict_proba(X_test)[:, 1]

# Apply threshold 0.69
threshold = 0.69
preds = (probas >= threshold).astype(int)

cm = confusion_matrix(y_test, preds)
tn, fp, fn, tp = cm.ravel()

metrics = {
    "test_rows": len(y_test),
    "benign_count": int((y_test == 0).sum()),
    "ransomware_count": int((y_test == 1).sum()),
    "threshold": threshold,
    "accuracy": float(accuracy_score(y_test, preds)),
    "balanced_accuracy": float(balanced_accuracy_score(y_test, preds)),
    "precision": float(precision_score(y_test, preds, zero_division=0)),
    "recall": float(recall_score(y_test, preds)),
    "f1": float(f1_score(y_test, preds)),
    "specificity": float(tn / (tn + fp)),
    "roc_auc": float(roc_auc_score(y_test, probas)),
    "confusion_matrix": {
        "TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)
    }
}

# Find which samples are missed (FN)
missed_indices = np.where((y_test == 1) & (preds == 0))[0]
print("Missed indices:", missed_indices)
for idx in missed_indices:
    print(f"Index {idx}: proba = {probas[idx]:.4f}")

# Check test_metadata.csv if exists
meta_test = Path("ml_model/processed/layer2_prepared/test_metadata.csv")
if meta_test.exists():
    df_meta_test = pd.read_csv(meta_test)
    for idx in missed_indices:
        print(f"Missed sample metadata row {idx}:", df_meta_test.iloc[idx].to_dict(), "proba:", probas[idx])

with open("verification_output/new_measurement_test_evaluation.json", "w", encoding="utf-8") as f:
    json.dump(metrics, f, indent=2)

print("NEW MEASUREMENT evaluation results:")
print(json.dumps(metrics, indent=2))
