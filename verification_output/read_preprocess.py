# Inspect preprocess.py in full to understand MLRan row counts and filtering
from pathlib import Path
p = Path("ml_model/preprocess.py")
with open(p, "r", encoding="utf-8") as f:
    lines = f.readlines()
for i, l in enumerate(lines):
    print(f"{i+1}: {l.rstrip()}")
