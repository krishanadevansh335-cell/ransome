# Read train_model.py around model instantiation and evaluation_results.txt
from pathlib import Path

# 1. train_model.py lines 170-230
with open("ml_model/train_model.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
print("=== train_model.py model definition ===")
for i in range(160, min(240, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")

# 2. Check if evaluation_results.txt exists
eval_res = Path("ml_model/evaluation/evaluation_results.txt")
print(f"=== evaluation_results.txt exists: {eval_res.exists()} ===")
if eval_res.exists():
    with open(eval_res, "r", encoding="utf-8") as f:
        print(f.read())
