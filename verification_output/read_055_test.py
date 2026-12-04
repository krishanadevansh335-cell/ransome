with open("ml_model/risk_engine.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i in range(1015, min(1070, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")
