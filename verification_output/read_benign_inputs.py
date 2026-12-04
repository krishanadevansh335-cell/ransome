# Read benign_layer2, benign_layer6a, etc. in risk_engine.py
with open("ml_model/risk_engine.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i in range(880, min(1030, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")
