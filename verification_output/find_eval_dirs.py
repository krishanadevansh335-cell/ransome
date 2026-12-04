# Let's search for final_test_results.json or layer3_evaluation across the entire repo
from pathlib import Path

for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git"]):
        continue
    if "evaluation" in str(p).lower() or "final" in str(p).lower():
        print(p)
