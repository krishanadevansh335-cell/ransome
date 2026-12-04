import sys, time, platform, psutil, joblib, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pandas as pd
import numpy as np

# System info
sys_info = {
    "platform": platform.platform(),
    "processor": platform.processor(),
    "cpu_count_logical": psutil.cpu_count(logical=True),
    "cpu_count_physical": psutil.cpu_count(logical=False),
    "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
    "python_version": platform.python_version()
}

# Measure single inference times with preloaded model and features
model = joblib.load("ml_model/models/layer3_model.joblib")
X_test = pd.read_csv("ml_model/processed/layer3_prepared/X_test_processed.csv")
row = X_test.iloc[[0]]

inf_times = []
for _ in range(50):
    t0 = time.perf_counter()
    _ = model.predict_proba(row)[:, 1]
    t1 = time.perf_counter()
    inf_times.append((t1 - t0) * 1000.0)

# Memory and CPU of python process
proc = psutil.Process()
mem_mb = proc.memory_info().rss / (1024 * 1024)

bench_results = {
    "system_info": sys_info,
    "inference_single_sample_ms": {
        "mean": float(np.mean(inf_times)),
        "std": float(np.std(inf_times)),
        "min": float(np.min(inf_times)),
        "max": float(np.max(inf_times))
    },
    "process_resources": {
        "memory_rss_mb": round(mem_mb, 2)
    }
}

with open("verification_output/new_measurement_latency.json", "w", encoding="utf-8") as f:
    json.dump(bench_results, f, indent=2)

print("Latency measurement done:")
print(json.dumps(bench_results, indent=2))
