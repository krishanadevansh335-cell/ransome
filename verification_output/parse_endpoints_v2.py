# Re-run full endpoint parser with regex matching empty string routes like @report_bp.route("", methods=["GET"])
import re
from pathlib import Path

backend_dir = Path("backend")
py_files = sorted(backend_dir.rglob("*.py"))

bp_prefixes = {
    "app": "",
    "monitor_bp": "/api/monitoring",
    "prediction_bp": "/api/predictions",
    "report_bp": "/api/reports",
    "auth_bp": "/api/auth",
    "demo_bp": "/api/demo",
    "detection_bp": "/api/detection"
}

endpoints = []

for pf in py_files:
    with open(pf, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
        
    for i, line in enumerate(lines):
        m = re.search(r'@(\w+)\.route\(\s*([\'"][^\'"]*[\'"])', line)
        if m:
            bp_name = m.group(1)
            raw_path = m.group(2).strip('\'"')
            
            methods_match = re.search(r'methods\s*=\s*\[(.*?)\]', line)
            if not methods_match and i + 1 < len(lines):
                methods_match = re.search(r'methods\s*=\s*\[(.*?)\]', lines[i+1])
            
            if methods_match:
                methods = [meth.strip(' \'"') for meth in methods_match.group(1).split(',')]
            else:
                methods = ["GET"]
                
            prefix = bp_prefixes.get(bp_name, "")
            full_path = prefix + raw_path
            if full_path == "":
                full_path = "/"
            is_demo = "/api/demo" in full_path or bp_name == "demo_bp"
            
            for meth in methods:
                endpoints.append({
                    "method": meth,
                    "path": full_path,
                    "raw_path": raw_path,
                    "blueprint": bp_name,
                    "file": str(pf).replace('\\', '/'),
                    "line": i + 1,
                    "is_demo": is_demo
                })

import json
print(f"Total method-path endpoints: {len(endpoints)}")
demo_eps = [e for e in endpoints if e["is_demo"]]
non_demo_eps = [e for e in endpoints if not e["is_demo"]]
print(f"Non-demo endpoints: {len(non_demo_eps)}")
print(f"Demo endpoints: {len(demo_eps)}")

with open("verification_output/task3_complete_endpoints.json", "w", encoding="utf-8") as f:
    json.dump({
        "total_method_endpoints": len(endpoints),
        "total_non_demo_method_endpoints": len(non_demo_eps),
        "total_demo_method_endpoints": len(demo_eps),
        "endpoints": endpoints
    }, f, indent=2)
