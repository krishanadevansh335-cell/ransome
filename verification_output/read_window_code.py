# Inspect BehavioralWindow in backend/monitor.py and ml_model/monitoring/behavioral_window.py
with open("backend/monitor.py", "r", encoding="utf-8") as f:
    mon_lines = f.readlines()

print("=== backend/monitor.py BehavioralWindow usage ===")
for i, l in enumerate(mon_lines):
    if any(k in l for k in ["BehavioralWindow", "window.add_event", "is_expired", "reset(", "clear(", "window_duration", "WINDOW_SECONDS"]):
        print(f"monitor.py:{i+1}: {l.rstrip()}")

with open("ml_model/monitoring/behavioral_window.py", "r", encoding="utf-8") as f:
    bw_lines = f.readlines()

print("\n=== ml_model/monitoring/behavioral_window.py ===")
for i, l in enumerate(bw_lines[:120]):
    print(f"behavioral_window.py:{i+1}: {l.rstrip()}")
