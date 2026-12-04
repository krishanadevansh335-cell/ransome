# Check workload definitions in ml_model/dataset_collection/
import os

for f in ["ml_model/dataset_collection/workloads_benign.py", "ml_model/dataset_collection/workloads_ransomware_sim.py"]:
    if os.path.exists(f):
        print(f"=== {f} ===")
        with open(f, "r", encoding="utf-8") as fp:
            for idx, line in enumerate(fp, 1):
                if any(k in line.lower() for k in ["500", "operation", "trial", "count", "def "]):
                    print(f"{idx}: {line.rstrip()}")
