import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, recall_score, confusion_matrix

base_model = joblib.load("ml_model/models/layer3_model.joblib")
clean_feat_names = list(base_model.feature_names_in_)

X_tr = pd.read_csv("ml_model/processed/layer3_prepared/X_train_processed.csv")
X_te = pd.read_csv("ml_model/processed/layer3_prepared/X_test_processed.csv")
y_tr = pd.read_csv("ml_model/processed/layer3_prepared/y_train.csv").squeeze("columns")
y_te = pd.read_csv("ml_model/processed/layer3_prepared/y_test.csv").squeeze("columns")

X_tr.columns = clean_feat_names
X_te.columns = clean_feat_names

# Base model on preprocessed X_te
proba_te = base_model.predict_proba(X_te)[:, 1]
pred_te = (proba_te >= 0.69).astype(int)
print(f"Base model on X_te: Accuracy = {accuracy_score(y_te, pred_te)*100:.2f}%, Recall = {recall_score(y_te, pred_te)*100:.2f}%")

# Train retrained RF on subsets:
groups = {
    "full": clean_feat_names,
    "drop entropy": [f for f in clean_feat_names if "entropy" not in f],
    "drop destructive-activity ratio": [f for f in clean_feat_names if f != "destructive_activity_ratio"],
    "drop file-event counts": [f for f in clean_feat_names if f not in ["files_created", "files_modified", "files_deleted", "files_renamed"]],
    "drop unique-extension": [f for f in clean_feat_names if f != "unique_extensions"],
    "drop process/system telemetry": [f for f in clean_feat_names if not any(sys_k in f for sys_k in ["process", "cpu", "memory"])]
}

results_proc = []
rf_params = base_model.get_params()

for g_name, g_feats in groups.items():
    rf = RandomForestClassifier(**rf_params)
    rf.fit(X_tr[g_feats], y_tr)
    p_te = rf.predict_proba(X_te[g_feats])[:, 1]
    pred_069 = (p_te >= 0.69).astype(int)
    acc = accuracy_score(y_te, pred_069)
    rec = recall_score(y_te, pred_069)
    cm = confusion_matrix(y_te, pred_069)
    results_proc.append({
        "ablation_group": g_name,
        "feature_count": len(g_feats),
        "threshold": 0.69,
        "test_accuracy": round(acc * 100, 2),
        "test_recall": round(rec * 100, 2),
        "confusion_matrix": cm.tolist()
    })

import json
print(json.dumps(results_proc, indent=2))
with open("verification_output/exact_ablation_results.json", "w", encoding="utf-8") as f:
    json.dump(results_proc, f, indent=2)
