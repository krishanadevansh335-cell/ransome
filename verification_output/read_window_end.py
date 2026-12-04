# Read the rest of BehavioralWindow to check is_expired and finalize/close
with open("ml_model/monitoring/behavioral_window.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i in range(120, len(lines)):
    print(f"{i+1}: {lines[i].rstrip()}")
