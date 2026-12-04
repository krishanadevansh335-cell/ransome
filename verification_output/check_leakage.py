import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd
import numpy as np
import json
from sklearn.preprocessing import StandardScaler
from scipy.spatial.distance import cdist

train_df = pd.read_csv("ml_model/processed/layer2_prepared/train_metadata.csv")
val_df = pd.read_csv("ml_model/processed/layer2_prepared/validation_metadata.csv")
test_df = pd.read_csv("ml_model/processed/layer2_prepared/test_metadata.csv")

from ml_model.feature_extraction.feature_schema import FEATURE_NAMES

num_features = [f for f in FEATURE_NAMES if f != "most_common_extension"]

X_tr_num = train_df[num_features].fillna(0).values
X_val_num = val_df[num_features].fillna(0).values
X_te_num = test_df[num_features].fillna(0).values

print("Sample counts: train =", len(X_tr_num), "val =", len(X_val_num), "test =", len(X_te_num))

X_tr_all = train_df[list(FEATURE_NAMES)]
X_val_all = val_df[list(FEATURE_NAMES)]
X_te_all = test_df[list(FEATURE_NAMES)]

tr_val_exact = 0
for _, r in X_val_all.iterrows():
    if (X_tr_all == r).all(axis=1).any():
        tr_val_exact += 1

tr_te_exact = 0
for _, r in X_te_all.iterrows():
    if (X_tr_all == r).all(axis=1).any():
        tr_te_exact += 1

val_te_exact = 0
for _, r in X_te_all.iterrows():
    if (X_val_all == r).all(axis=1).any():
        val_te_exact += 1

print(f"Exact feature duplicates between train and val: {tr_val_exact}")
print(f"Exact feature duplicates between train and test: {tr_te_exact}")
print(f"Exact feature duplicates between val and test: {val_te_exact}")

scaler = StandardScaler()
X_tr_scaled = scaler.fit_transform(X_tr_num)
X_val_scaled = scaler.transform(X_val_num)
X_te_scaled = scaler.transform(X_te_num)

d_tr_val = cdist(X_val_scaled, X_tr_scaled, metric="euclidean")
d_tr_te = cdist(X_te_scaled, X_tr_scaled, metric="euclidean")
d_val_te = cdist(X_te_scaled, X_val_scaled, metric="euclidean")

near_dup_counts = {}
for eps in [0.01, 0.05, 0.1, 0.2, 0.5, 1.0]:
    near_dup_counts[eps] = {
        "val_near_train": int((d_tr_val.min(axis=1) < eps).sum()),
        "test_near_train": int((d_tr_te.min(axis=1) < eps).sum()),
        "test_near_val": int((d_val_te.min(axis=1) < eps).sum())
    }

print("\nNear duplicate counts by Euclidean distance in standardized space:")
print(json.dumps(near_dup_counts, indent=2))

print(f"Within train duplicates: {train_df[list(FEATURE_NAMES)].duplicated().sum()}")
print(f"Within val duplicates: {val_df[list(FEATURE_NAMES)].duplicated().sum()}")
print(f"Within test duplicates: {test_df[list(FEATURE_NAMES)].duplicated().sum()}")

leakage_report = {
    "sample_counts": {"train": len(train_df), "validation": len(val_df), "test": len(test_df)},
    "exact_cross_split_duplicates": {
        "train_validation": tr_val_exact,
        "train_test": tr_te_exact,
        "validation_test": val_te_exact
    },
    "within_split_duplicates": {
        "train": int(train_df[list(FEATURE_NAMES)].duplicated().sum()),
        "validation": int(val_df[list(FEATURE_NAMES)].duplicated().sum()),
        "test": int(test_df[list(FEATURE_NAMES)].duplicated().sum())
    },
    "near_duplicates": near_dup_counts
}

with open("verification_output/task10_leakage_report.json", "w", encoding="utf-8") as f:
    json.dump(leakage_report, f, indent=2)

print("\nWrote task10_leakage_report.json")
