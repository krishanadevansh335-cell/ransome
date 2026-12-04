# Let's inspect:
# 1. generate_layer2_dataset.py and prepare_layer2_dataset.py for scenarios, trials, 15 trials, 500 operations
# 2. Search for 500 operations and 15 trials
# 3. Check ablation and baseline scripts / results
# 4. Check latency & resources files / numbers
# 5. Check risk_engine.py and alert_engine.py
# 6. Check BehavioralWindow sliding vs tumbling
# 7. Check duplicates / data leakage
import os
import json
import re
from pathlib import Path

out_dir = Path("verification_output")

# --- 1. Search for 500 operations, 15 trials, etc. ---
keywords = ["500", "operation", "trial", "trials", "scenario", "15"]
matches_trials = []
for p in Path("ml_model").rglob("*.py"):
    with open(p, "r", encoding="utf-8", errors="ignore") as f:
        for idx, line in enumerate(f, 1):
            if any(k in line.lower() for k in ["trial", "500", "15 trials", "15 samples", "workload"]):
                matches_trials.append((str(p), idx, line.strip()))

with open(out_dir / "matches_trials.txt", "w", encoding="utf-8") as f:
    for m in matches_trials[:100]:
        f.write(f"{m[0]}:{m[1]} -> {m[2]}\n")

# --- 2. Check generate_layer2_dataset.py for scenarios ---
with open("ml_model/generate_layer2_dataset.py", "r", encoding="utf-8") as f:
    gen_code = f.read()

# --- 3. Check prepare_layer2_dataset.py for scenarios in train/val/test ---
with open("ml_model/prepare_layer2_dataset.py", "r", encoding="utf-8") as f:
    prep_code = f.read()

with open(out_dir / "gen_and_prep_excerpts.txt", "w", encoding="utf-8") as f:
    f.write("=== generate_layer2_dataset.py top ===\n" + gen_code[:3000] + "\n\n")
    f.write("=== prepare_layer2_dataset.py top ===\n" + prep_code[:3000] + "\n\n")

print("Saved trial matches and gen/prep excerpts")
