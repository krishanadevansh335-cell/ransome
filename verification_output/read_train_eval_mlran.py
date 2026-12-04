# Inspect train_model.py and evaluate_model.py in full
from pathlib import Path

for fn in ["ml_model/train_model.py", "ml_model/evaluate_model.py"]:
    print(f"=== {fn} ===")
    with open(fn, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            print(f"{idx}: {line.rstrip()}")
