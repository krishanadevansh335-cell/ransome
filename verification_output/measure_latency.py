import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import time
import platform
import psutil
import joblib
import pandas as pd
import numpy as np
import json

sys_info = {
    "platform": platform.platform(),
    "processor": platform.processor(),
    "cpu_count_logical": psutil.cpu_count(logical=True),
    "cpu_count_physical": psutil.cpu_count(logical=False),
    "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
    "python_version": platform.python_version()
}

from ml_model.feature_extraction.feature_extractor import FeatureExtractor
fe = FeatureExtractor(window_seconds=30.0)

now = time.time()
for i in range(50):
    fe.add_event("MODIFIED", f"C:/test/file_{i}.docx", timestamp=now + (i*0.1))

fe_times = []
for _ in range(100):
    t0 = time.perf_counter()
    res = fe.extract()
    t1 = time.perf_counter()
    fe_times.append((t1 - t0) * 1000.0)

model = joblib.load("ml_model/models/layer3_model.joblib")
X_test = pd.read_csv("ml_model/processed/layer3_prepared/X_test_processed.csv")

inf_times = []
for _ in range(100):
    row = X_test.iloc[[0]]
    t0 = time.perf_counter()
    _ = model.predict_proba(row)[:, 1]
    t1 = time.perf_counter()
    inf_times.append((t1 - t0) * 1000.0)

proc = psutil.Process()
mem_mb = proc.memory_info().rss / (1024 * 1024)
cpu_pct = proc.cpu_percent(interval=0.1)

bench_results = {
    "system_info": sys_info,
    "feature_extraction_ms": {
        "mean": float(np.mean(fe_times)),
        "std": float(np.std(fe_times)),
        "min": float(np.min(fe_times)),
        "max": float(np.max(fe_times))
    },
    "inference_single_sample_ms": {
        "mean": float(np.mean(inf_times)),
        "std": float(np.std(inf_times)),
        "min": float(np.min(inf_times)),
        "max": float(np.max(inf_times))
    },
    "process_resources": {
        "memory_rss_mb": round(mem_mb, 2),
        "cpu_percent": cpu_pct
    }
}

with open("verification_output/new_measurement_latency.json", "w", encoding="utf-8") as f:
    json.dump(bench_results, f, indent=2)

print("NEW MEASUREMENT latency and resource results:")
print(json.dumps(bench_results, indent=2))
