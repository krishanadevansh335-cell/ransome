# Comprehensive exploration script for Tasks 2 - 11
import os
import sys
import json
import glob
import re
from pathlib import Path

out_dir = Path("verification_output")

results = {}

# ==========================================
# Task 2: MLRan files & scripts
# ==========================================
mlran_files = []
for p in Path("ml_model").rglob("*mlran*"):
    mlran_files.append(str(p))
for p in Path("ml_model/dataset").rglob("*"):
    if p.is_file():
        mlran_files.append(str(p))

results["mlran_files"] = mlran_files

# ==========================================
# Task 3: Routes & Endpoints
# ==========================================
routes = []
backend_dir = Path("backend")
for py_file in backend_dir.rglob("*.py"):
    with open(py_file, "r", encoding="utf-8", errors="ignore") as f:
        for idx, line in enumerate(f, 1):
            if "@app.route(" in line or "@monitor_bp.route(" in line or "@prediction_bp.route(" in line or "@report_bp.route(" in line or "@auth_bp.route(" in line or "@demo_bp.route(" in line or "@detection_bp.route(" in line or "route(" in line and ("methods=" in line or "/api" in line):
                routes.append({
                    "file": str(py_file),
                    "line": idx,
                    "text": line.strip()
                })
results["routes"] = routes

# SocketIO events
socket_events = []
for py_file in backend_dir.rglob("*.py"):
    with open(py_file, "r", encoding="utf-8", errors="ignore") as f:
        for idx, line in enumerate(f, 1):
            if "@socketio.on" in line or "emit(" in line or "send(" in line:
                socket_events.append({
                    "file": str(py_file),
                    "line": idx,
                    "text": line.strip()
                })
results["socket_events"] = socket_events

# ==========================================
# Task 4 & 10: Dataset files & Splits
# ==========================================
dataset_scripts = []
for p in Path("ml_model").rglob("*.py"):
    name = p.name.lower()
    if any(k in name for k in ["dataset", "generate", "prepare", "train", "split", "validate"]):
        dataset_scripts.append(str(p))
results["dataset_scripts"] = dataset_scripts

# ==========================================
# Task 5: Ablation and Baseline
# ==========================================
ablation_files = []
for p in Path("ml_model").rglob("*"):
    if any(k in p.name.lower() for k in ["ablat", "baseline", "single_threshold", "threshold"]):
        ablation_files.append(str(p))
for p in Path("tests").rglob("*"):
    if any(k in p.name.lower() for k in ["ablat", "baseline", "threshold"]):
        ablation_files.append(str(p))
results["ablation_files"] = ablation_files

# ==========================================
# Task 6: MLRan model / training scripts
# ==========================================
mlran_scripts = [f for f in mlran_files if f.endswith(".py") or f.endswith(".ipynb") or f.endswith(".json") or f.endswith(".csv")]
results["mlran_scripts_data"] = mlran_scripts

# ==========================================
# Task 7: Latency & Resources
# ==========================================
bench_files = []
for p in Path(".").rglob("*"):
    if any(k in p.name.lower() for k in ["bench", "latency", "profile", "perf", "resource", "timing", "measure"]):
        if not any(ign in str(p) for ign in [".venv", "node_modules", ".git"]):
            bench_files.append(str(p))
results["bench_files"] = bench_files

# ==========================================
# Task 8: Risk Engine
# ==========================================
results["risk_engine_exists"] = Path("ml_model/risk_engine.py").exists()
results["alert_engine_exists"] = Path("ml_model/alert_engine.py").exists()

# ==========================================
# Task 9: BehavioralWindow
# ==========================================
window_refs = []
for p in [Path("backend/monitor.py"), Path("ml_model/monitoring/behavioral_window.py")]:
    if p.exists():
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                if any(k in line for k in ["class BehavioralWindow", "def add_event", "def is_expired", "def reset", "def clear", "WINDOW_SECONDS", "window_size", "sliding", "tumbling"]):
                    window_refs.append({
                        "file": str(p),
                        "line": idx,
                        "text": line.strip()
                    })
results["window_refs"] = window_refs

# ==========================================
# Task 11: Metric strings search
# ==========================================
metrics_search = []
target_strs = ["97.14", "96.97", "97.30", "98.45", "97.98", "0.69", "12.45", "28.6", "3.18", "1,250", "1250", "44.96", "80.43", "62.02"]
for p in Path(".").rglob("*"):
    if p.is_file() and not any(ign in str(p) for ign in [".venv", "node_modules", ".git", "verification_output"]):
        # skip large binary files
        if p.suffix in [".joblib", ".pkl", ".png", ".jpg", ".exe", ".bin", ".woff", ".woff2", ".pdf"]:
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, 1):
                    for ts in target_strs:
                        if ts in line:
                            metrics_search.append({
                                "target": ts,
                                "file": str(p),
                                "line": idx,
                                "text": line.strip()[:150]
                            })
        except Exception:
            pass

results["metrics_search"] = metrics_search

with open(out_dir / "exploration_overview.json", "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)

print("Exploration overview written successfully")
