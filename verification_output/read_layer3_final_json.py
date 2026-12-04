# Read ml_model/processed/layer3_training/final_test_results.json
import json
from pathlib import Path

p = Path("ml_model/processed/layer3_training/final_test_results.json")
with open(p, "r", encoding="utf-8") as f:
    print(f.read())
