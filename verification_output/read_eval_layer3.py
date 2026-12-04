# Inspect evaluate_layer3_final.py completely, and run it to verify metrics
import json
from pathlib import Path
import pandas as pd

with open("ml_model/evaluate_layer3_final.py", "r", encoding="utf-8") as f:
    code = f.read()
print("=== evaluate_layer3_final.py length:", len(code))
print(code[:1500])
print("...")
print(code[-1500:])
