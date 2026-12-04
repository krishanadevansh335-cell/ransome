# Read risk_engine.py and alert_engine.py completely to answer Task 8
with open("ml_model/risk_engine.py", "r", encoding="utf-8") as f:
    risk_code = f.readlines()

print(f"=== ml_model/risk_engine.py ({len(risk_code)} lines) ===")
for i, l in enumerate(risk_code):
    if any(k in l for k in ["weights", "0.50", "0.20", "0.15", "def calculate_risk", "def evaluate_risk", "def ", "class ", "override", "floor", "escalat", "minimum", "CRITICAL", "HIGH", "GUARDED", "LOW"]):
        print(f"{i+1}: {l.rstrip()}")

with open("ml_model/alert_engine.py", "r", encoding="utf-8") as f:
    alert_code = f.readlines()

print(f"\n=== ml_model/alert_engine.py ({len(alert_code)} lines) ===")
for i, l in enumerate(alert_code):
    if any(k in l for k in ["def ", "class ", "override", "floor", "escalat", "minimum", "CRITICAL", "HIGH", "GUARDED", "LOW", "rule", "threshold"]):
        print(f"{i+1}: {l.rstrip()}")
