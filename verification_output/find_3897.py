# Check X_train.csv and X_test.csv in ml_model/processed
import pandas as pd
from pathlib import Path

xtr = pd.read_csv("ml_model/processed/X_train.csv")
xte = pd.read_csv("ml_model/processed/X_test.csv")
ytr = pd.read_csv("ml_model/processed/y_train.csv")
yte = pd.read_csv("ml_model/processed/y_test.csv")

print(f"X_train shape: {xtr.shape}")
print(f"X_test shape: {xte.shape}")
print(f"Total processed samples: {len(xtr) + len(xte)}")
print(f"y_train value counts:\n{ytr.value_counts()}")
print(f"y_test value counts:\n{yte.value_counts()}")

# Search where 3897 or 2922 comes from across repo
import os
for root, dirs, files in os.walk("."):
    if any(k in root for k in [".venv", "node_modules", ".git", "verification_output"]):
        continue
    for f in files:
        if f.endswith((".py", ".md", ".txt", ".json", ".csv")):
            p = os.path.join(root, f)
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as fp:
                    content = fp.read()
                    if "3897" in content or "3,897" in content or "2922" in content or "2,922" in content:
                        print(f"MATCH: {p}")
            except Exception:
                pass
