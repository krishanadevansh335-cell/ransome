with open("backend/socket_events.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, l in enumerate(lines):
    if "@socketio.on" in l or "emit(" in l:
        print(f"socket_events.py:{i+1}: {l.rstrip()}")
