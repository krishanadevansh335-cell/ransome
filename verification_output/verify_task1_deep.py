# Deep dive for Tasks 2, 4, 5, 6, 7, 8, 9, 10, 11
import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
from pathlib import Path

out_dir = Path("verification_output")

# --- Task 1: Check sklearn in saved model joblib ---
model_joblib_path = Path("ml_model/models/layer3_model.joblib")
joblib_sklearn_version = "NOT FOUND"
if model_joblib_path.exists():
    try:
        loaded_model = joblib.load(model_joblib_path)
        # Check __module__, sklearn version if stored
        import sklearn
        joblib_sklearn_version = getattr(loaded_model, "_sklearn_version", "attribute _sklearn_version not present")
    except Exception as e:
        joblib_sklearn_version = f"Error loading: {e}"

# Also check layer3_metadata.json completely
with open("ml_model/models/layer3_metadata.json", "r", encoding="utf-8") as f:
    meta_json = json.load(f)

# Also check MySQL version from docker, configs, etc.
mysql_version_info = "NOT FOUND"
for cfg in [".env", ".env.example", "backend/.env.example", "database/schema.sql"]:
    if os.path.exists(cfg):
        with open(cfg, "r", encoding="utf-8") as f:
            c = f.read()
            for line in c.splitlines():
                if "mysql" in line.lower() or "version" in line.lower() or "port" in line.lower():
                    pass # We'll inspect configs

# Try connecting to MySQL if running
try:
    import pymysql
    # read from .env if possible
    env_vars = {}
    if os.path.exists(".env"):
        with open(".env", "r", encoding="utf-8") as f:
            for l in f:
                if "=" in l and not l.startswith("#"):
                    k, v = l.strip().split("=", 1)
                    env_vars[k.strip()] = v.strip()
    conn = pymysql.connect(
        host=env_vars.get("MYSQL_HOST", "127.0.0.1"),
        user=env_vars.get("MYSQL_USER", "root"),
        password=env_vars.get("MYSQL_PASSWORD", ""),
        port=int(env_vars.get("MYSQL_PORT", 3306)),
        connect_timeout=2
    )
    with conn.cursor() as cur:
        cur.execute("SELECT VERSION()")
        mysql_version_info = cur.fetchone()[0]
    conn.close()
except Exception as e:
    mysql_version_info = f"Cannot connect to MySQL server ({e})"

task1_report = {
    "joblib_model_sklearn_version": str(joblib_sklearn_version),
    "layer3_metadata_content": meta_json,
    "mysql_version": mysql_version_info
}
with open(out_dir / "task1_detail.json", "w", encoding="utf-8") as f:
    json.dump(task1_report, f, indent=2)

print("Task 1 detail done")
