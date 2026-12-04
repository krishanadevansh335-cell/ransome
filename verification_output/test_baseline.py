# Test baseline on destructive_activity_ratio:
# "Single-threshold baseline on destructive_activity_ratio: 80.43% train+validation, 44.96% test."
import pandas as pd
import numpy as np

# Load train, validation, and test metadata or prepared datasets
train_df = pd.read_csv("ml_model/processed/layer2_prepared/train_metadata.csv")
val_df = pd.read_csv("ml_model/processed/layer2_prepared/validation_metadata.csv")
test_df = pd.read_csv("ml_model/processed/layer2_prepared/test_metadata.csv")

train_val_df = pd.concat([train_df, val_df], ignore_index=True)

print(f"train_val rows: {len(train_val_df)} (train={len(train_df)}, val={len(val_df)})")
print(f"test rows: {len(test_df)}")

feature = "destructive_activity_ratio"
y_tv = train_val_df["label"].values
x_tv = train_val_df[feature].values

y_test = test_df["label"].values
x_test = test_df[feature].values

print(f"\nx_tv min={x_tv.min()}, max={x_tv.max()}, mean={x_tv.mean()}")
print(f"x_test min={x_test.min()}, max={x_test.max()}, mean={x_test.mean()}")

# Let's search all possible thresholds on train+validation to see where 80.43% comes from!
# 80.43% of 230 samples: 230 * 0.804347826 = 185! Exactly 185 / 230 = 0.8043478 (80.43%)!
# Let's test all thresholds and directions (>= th, or <= th):
matches = []
for th in np.unique(np.concatenate([x_tv, x_test])):
    # Direction 1: predict 1 if x >= th else 0
    pred_tv1 = (x_tv >= th).astype(int)
    acc_tv1 = (pred_tv1 == y_tv).mean()
    
    # Direction 2: predict 1 if x <= th else 0
    pred_tv2 = (x_tv <= th).astype(int)
    acc_tv2 = (pred_tv2 == y_tv).mean()
    
    # Check if acc_tv is ~80.43% (185/230)
    for d, acc, p_tv, p_te in [(">= th", acc_tv1, pred_tv1, (x_test >= th).astype(int)),
                               ("<= th", acc_tv2, pred_tv2, (x_test <= th).astype(int))]:
        if abs(acc - 0.8043478) < 1e-4:
            acc_te = (p_te == y_test).mean()
            matches.append({
                "direction": d,
                "threshold": float(th),
                "acc_tv": float(acc),
                "acc_test": float(acc_te),
                "test_correct": int((p_te == y_test).sum()),
                "test_total": len(y_test)
            })

print(f"\nFound {len(matches)} threshold matches for 80.43% on train+val:")
for m in matches:
    print(m)
