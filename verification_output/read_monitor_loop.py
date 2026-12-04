# Check monitor.py around how BehavioralWindow is opened, expired, and closed/reset in the loop
with open("backend/monitor.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, l in enumerate(lines):
    if "is_expired" in l or "finalize()" in l or "start()" in l and "behavioral_window" in l:
        print(f"monitor.py around line {i+1}:")
        for j in range(max(0, i-5), min(len(lines), i+15)):
            print(f"  {j+1}: {lines[j].rstrip()}")
        print("-" * 50)
