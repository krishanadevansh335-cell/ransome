# Let's inspect the entire codebase for where 359, 160, 70, 129, and scenarios come from!
import os
import re

for fname in ["ml_model/generate_layer2_dataset.py", "ml_model/prepare_layer2_dataset.py", "ml_model/validate_layer2_dataset.py", "ml_model/preprocess_layer3.py", "ml_model/train_layer3.py", "ml_model/evaluate_layer3_final.py"]:
    if os.path.exists(fname):
        print(f"=== {fname} ===")
        with open(fname, "r", encoding="utf-8") as f:
            lines = f.readlines()
            for i, l in enumerate(lines[:80]):
                print(f"{i+1}: {l.rstrip()}")
