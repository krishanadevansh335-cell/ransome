# Check report_routes.py for any other endpoints like GET /api/reports
with open("backend/routes/report_routes.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, l in enumerate(lines):
    if "route(" in l:
        print(f"report_routes.py:{i+1}: {l.rstrip()}")
