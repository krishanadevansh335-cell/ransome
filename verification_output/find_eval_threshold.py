# Check decision threshold and tuning in evaluate_model.py
with open("ml_model/evaluate_model.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, l in enumerate(lines):
    if "predict(" in l or "predict_proba" in l or "threshold" in l:
        print(f"Line {i+1}: {l.rstrip()}")
