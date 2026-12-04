# Parse all Flask routes exactly
import os, sys, re
from pathlib import Path

backend_dir = Path("backend")
py_files = sorted(backend_dir.rglob("*.py"))

endpoints = []

for pf in py_files:
    with open(pf, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
        
    for i, line in enumerate(lines):
        # Match @<something>.route(...)
        m = re.search(r'@(\w+)\.route\(\s*([\'"][^\'"]+[\'"])', line)
        if m:
            bp_name = m.group(1)
            raw_path = m.group(2).strip('\'"')
            
            # Check methods
            methods_match = re.search(r'methods\s*=\s*\[(.*?)\]', line)
            if not methods_match and i + 1 < len(lines):
                # might be on next line
                methods_match = re.search(r'methods\s*=\s*\[(.*?)\]', lines[i+1])
            
            if methods_match:
                methods = [meth.strip(' \'"') for meth in methods_match.group(1).split(',')]
            else:
                methods = ["GET"] # default Flask method
                
            endpoints.append({
                "file": str(pf).replace('\\', '/'),
                "line": i + 1,
                "bp": bp_name,
                "path": raw_path,
                "methods": methods
            })

print(f"Total route decorators found: {len(endpoints)}")

# Map blueprints to prefixes:
# In app.py:
# app.register_blueprint(monitor_bp, url_prefix='/api/monitoring')
# app.register_blueprint(prediction_bp, url_prefix='/api/predictions')
# app.register_blueprint(report_bp, url_prefix='/api/reports')
# app.register_blueprint(auth_bp, url_prefix='/api/auth')
# app.register_blueprint(demo_bp, url_prefix='/api/demo')
# app.register_blueprint(detection_bp, url_prefix='/api/detection')

bp_prefixes = {
    "app": "",
    "monitor_bp": "/api/monitoring",
    "prediction_bp": "/api/predictions",
    "report_bp": "/api/reports",
    "auth_bp": "/api/auth",
    "demo_bp": "/api/demo",
    "detection_bp": "/api/detection"
}

formatted_endpoints = []
for ep in endpoints:
    prefix = bp_prefixes.get(ep["bp"], "")
    full_path = prefix + ep["path"]
    is_demo = "/api/demo" in full_path or ep["bp"] == "demo_bp"
    for m in ep["methods"]:
        formatted_endpoints.append({
            "method": m,
            "path": full_path,
            "raw_path": ep["path"],
            "blueprint": ep["bp"],
            "file": ep["file"],
            "line": ep["line"],
            "is_demo": is_demo
        })

print(f"Total method-path endpoints: {len(formatted_endpoints)}")
demo_eps = [e for e in formatted_endpoints if e["is_demo"]]
non_demo_eps = [e for e in formatted_endpoints if not e["is_demo"]]
print(f"Demo endpoints: {len(demo_eps)}")
print(f"Non-demo endpoints: {len(non_demo_eps)}")

# Save to verification_output/task3_endpoints.json
import json
with open("verification_output/task3_endpoints.json", "w", encoding="utf-8") as f:
    json.dump({
        "total_method_endpoints": len(formatted_endpoints),
        "total_non_demo_method_endpoints": len(non_demo_eps),
        "total_demo_method_endpoints": len(demo_eps),
        "total_route_decorators": len(endpoints),
        "endpoints": formatted_endpoints
    }, f, indent=2)

for e in formatted_endpoints:
    demo_tag = "[DEMO]" if e["is_demo"] else "      "
    print(f"{demo_tag} {e['method']:<6} {e['path']:<35} ({e['file']}:{e['line']})")
