# Inspect evaluate_risk lines 680 to 860 in risk_engine.py
with open("ml_model/risk_engine.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i in range(680, min(860, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")
