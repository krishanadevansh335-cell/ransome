# Inspect evaluate_model.py, train_model.py, preprocess.py, etc.
import os
import re

for fname in ["ml_model/train_model.py", "ml_model/evaluate_model.py", "ml_model/preprocess.py", "ml_model/dataset/MLRan/README.md"]:
    if os.path.exists(fname):
        print(f"=== {fname} ===")
        with open(fname, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
            for i, l in enumerate(lines[:60]):
                print(f"{i+1}: {l.rstrip()}")
