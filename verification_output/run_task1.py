# verification runner
import os
import sys
import json
import importlib.metadata
import re
from pathlib import Path

out_dir = Path("verification_output")
out_dir.mkdir(exist_ok=True)

# 1. Versions
packages = ['watchdog', 'scikit-learn', 'xgboost', 'flask', 'python-socketio', 'Flask-SocketIO', 'reportlab', 'pymysql']
installed = {}
for p in packages:
    try:
        installed[p] = importlib.metadata.version(p)
    except Exception as e:
        installed[p] = f"NOT INSTALLED ({e})"

frontend_deps = {}
frontend_pkg = Path("frontend/package.json")
if frontend_pkg.exists():
    with open(frontend_pkg, "r", encoding="utf-8") as f:
        pkg = json.load(f)
        deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
        for k in ["react", "vite", "socket.io-client"]:
            frontend_deps[k] = deps.get(k, "NOT FOUND")

meta_path = Path("ml_model/models/layer3_metadata.json")
meta_sklearn = "NOT FOUND"
if meta_path.exists():
    with open(meta_path, "r", encoding="utf-8") as f:
        m = json.load(f)
        meta_sklearn = m.get("environment", {}).get("scikit_learn") or m.get("model", {}).get("sklearn_version") or m.get("sklearn_version", "NOT FOUND")

version_res = {
    "python": sys.version,
    "python_packages": installed,
    "frontend_dependencies": frontend_deps,
    "metadata_sklearn": meta_sklearn
}

with open(out_dir / "task1_versions.json", "w", encoding="utf-8") as f:
    json.dump(version_res, f, indent=2)

print("Task 1 versions completed")
