# Let's inspect preprocessed features in layer3_prepared:
# In layer3_prepared, X_train_processed.csv, X_test_processed.csv were prepared with the exact pipeline!
import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, recall_score, confusion_matrix

# Load preprocessed feature names
with open("ml_model/processed/layer3_prepared/processed_feature_names.txt", "r") as f:
    feat_names = [line.strip() for line in f if line.strip()]

print("Total processed features:", len(feat_names))
print("Processed feature names:", feat_names)

X_tr = pd.read_csv("ml_model/processed/layer3_prepared/X_train_processed.csv")
X_te = pd.read_csv("ml_model/processed/layer3_prepared/X_test_processed.csv")
y_tr = pd.read_csv("ml_model/processed/layer3_prepared/y_train.csv").squeeze("columns")
y_te = pd.read_csv("ml_model/processed/layer3_prepared/y_test.csv").squeeze("columns")

# Assign column names to X_tr and X_te
X_tr.columns = feat_names
X_te.columns = feat_names

# The saved baseline model:
base_model = joblib.load("ml_model/models/layer3_model.joblib")
print("Base model on preprocessed X_te (all features):")
proba_te = base_model.predict_proba(X_te)[:, 1]
pred_te = (proba_te >= 0.69).astype(int)
print(f"Full accuracy: {accuracy_score(y_te, pred_te)*100:.2f}%, recall: {recall_score(y_te, pred_te)*100:.2f}%")

# Now let's train RF with features dropped directly from processed matrix!
# Feature mapping in processed matrix:
# Notice: 'average_entropy', 'maximum_entropy'
# 'destructive_activity_ratio'
# 'unique_extensions'
# system telemetry features: 'process_count', 'accessible_process_count', 'running_process_count', 'cpu_usage_percent', 'memory_usage_percent', 'memory_used_bytes', 'memory_available_bytes' (the zero variance ones were dropped by pipeline!)
groups = {
    "full": feat_names,
    "drop entropy": [f for f in feat_names if "entropy" not in f],
    "drop destructive-activity ratio": [f for f in feat_names if "destructive_activity_ratio" not in f],
    "drop unique-extension": [f for f in feat_names if "unique_extensions" not in f],
    "drop process/system telemetry": [f for f in feat_names if not any(sys_k in f for sys_k in ["process", "cpu", "memory"])]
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
        "group": g_name,
        "features": len(g_feats),
        "acc": round(acc * 100, 2),
        "rec": round(rec * 100, 2),
        "cm": cm.tolist()
    })

print(pd.DataFrame(results_proc))
