# Check final_test_results.json
import json
from pathlib import Path

res_path = Path("ml_model/processed/layer3_evaluation/final_test_results.json")
print("final_test_results.json exists:", res_path.exists())
if res_path.exists():
    with open(res_path, "r", encoding="utf-8") as f:
        print(f.read())
