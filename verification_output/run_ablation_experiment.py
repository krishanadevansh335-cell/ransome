import sys, os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
import numpy as np
import json
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, recall_score, confusion_matrix
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

# Load raw train, validation, and test datasets
train_df = pd.read_csv("ml_model/processed/layer2_prepared/train_metadata.csv")
val_df = pd.read_csv("ml_model/processed/layer2_prepared/validation_metadata.csv")
test_df = pd.read_csv("ml_model/processed/layer2_prepared/test_metadata.csv")

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES

def get_preprocessor(feature_list):
    cat_cols = [c for c in feature_list if c == "most_common_extension"]
    num_cols = [c for c in feature_list if c != "most_common_extension"]
    
    transformers = []
    if num_cols:
        from sklearn.pipeline import Pipeline
        num_pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler())
        ])
        transformers.append(("num", num_pipe, num_cols))
    if cat_cols:
        from sklearn.pipeline import Pipeline
        cat_pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False))
        ])
        transformers.append(("cat", cat_pipe, cat_cols))
        
    return ColumnTransformer(transformers=transformers)

ablation_definitions = {
    "full (all 33 features)": list(FEATURE_NAMES),
    "drop entropy": [f for f in FEATURE_NAMES if f not in ["average_entropy", "maximum_entropy"]],
    "drop destructive-activity ratio": [f for f in FEATURE_NAMES if f != "destructive_activity_ratio"],
    "drop file-event counts (4 basic counts)": [f for f in FEATURE_NAMES if f not in ["files_created", "files_modified", "files_deleted", "files_renamed"]],
    "drop file-event counts (all rate/count features)": [f for f in FEATURE_NAMES if f not in ["files_created", "files_modified", "files_deleted", "files_renamed", "events_per_second", "creations_per_second", "modifications_per_second", "deletions_per_second", "renames_per_second", "unique_files_affected"]],
    "drop unique-extension (only unique_extensions)": [f for f in FEATURE_NAMES if f != "unique_extensions"],
    "drop unique-extension (all extension features)": [f for f in FEATURE_NAMES if f not in ["unique_extensions", "most_common_extension", "most_common_extension_count"]],
    "drop process/system telemetry (all 10 system features)": [f for f in FEATURE_NAMES if f not in [
        "process_count", "accessible_process_count", "new_process_count", "terminated_process_count",
        "running_process_count", "sleeping_process_count", "cpu_usage_percent", "memory_usage_percent",
        "memory_used_bytes", "memory_available_bytes"
    ]]
}

results = []

y_train = train_df["label"].values
y_val = val_df["label"].values
y_test = test_df["label"].values

import joblib
base_model = joblib.load("ml_model/models/layer3_model.joblib")
rf_params = base_model.get_params()

for name, feats in ablation_definitions.items():
    preproc = get_preprocessor(feats)
    X_tr_proc = preproc.fit_transform(train_df[feats])
    X_val_proc = preproc.transform(val_df[feats])
    X_te_proc = preproc.transform(test_df[feats])
    
    rf = RandomForestClassifier(**rf_params)
    rf.fit(X_tr_proc, y_train)
    
    proba_te = rf.predict_proba(X_te_proc)[:, 1]
    pred_te_069 = (proba_te >= 0.69).astype(int)
    
    acc = accuracy_score(y_test, pred_te_069)
    rec = recall_score(y_test, pred_te_069)
    cm = confusion_matrix(y_test, pred_te_069)
    
    results.append({
        "ablation_group": name,
        "feature_count": len(feats),
        "threshold": 0.69,
        "test_accuracy": round(acc * 100, 2),
        "test_recall": round(rec * 100, 2),
        "confusion_matrix": cm.tolist()
    })

print(json.dumps(results, indent=2))
with open("verification_output/new_measurement_ablation.json", "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)
