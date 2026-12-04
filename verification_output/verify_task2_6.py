# Verification script for Tasks 2, 4, 6
import os
import sys
import json
import pandas as pd
from pathlib import Path

out_dir = Path("verification_output")

# --- Task 2 & 6: MLRan Data & Scripts ---
mlran_info = {}

# Locate MLRan data files
mlran_dir = Path("ml_model/dataset/MLRan")
mlran_files = list(mlran_dir.rglob("*")) if mlran_dir.exists() else []
mlran_info["files"] = [str(f) for f in mlran_files if f.is_file()]

# Check CSV files in MLRan
csv_counts = {}
for f in mlran_files:
    if f.suffix == ".csv":
        try:
            df = pd.read_csv(f)
            csv_counts[str(f)] = {
                "shape": list(df.shape),
                "columns": list(df.columns[:10])
            }
        except Exception as e:
            csv_counts[str(f)] = f"error: {e}"

mlran_info["csv_shapes"] = csv_counts

# Look for MLRan train / eval scripts
scripts = [
    "ml_model/train_model.py",
    "ml_model/evaluate_model.py",
    "ml_model/preprocess.py",
    "ml_model/models/mlran_random_forest.joblib"
]
script_details = {}
for s in scripts:
    p = Path(s)
    if p.exists():
        if p.suffix == ".py":
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                script_details[s] = {
                    "length": len(content),
                    "mentions_mlran": "mlran" in content.lower(),
                    "mentions_3897": "3897" in content or "3,897" in content,
                    "mentions_483": "483" in content,
                    "mentions_9682": "96.82" in content or "0.9682" in content
                }
        else:
            script_details[s] = {"exists": True, "size": p.stat().st_size}
    else:
        script_details[s] = {"exists": False}

mlran_info["scripts"] = script_details

with open(out_dir / "task2_6_mlran.json", "w", encoding="utf-8") as f:
    json.dump(mlran_info, f, indent=2)

print("Task 2 & 6 data collected")
