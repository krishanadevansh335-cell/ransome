# Search for ablation or baseline scripts in ml_model or tests
from pathlib import Path

for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git"]):
        continue
    name = p.name.lower()
    if any(k in name for k in ["ablat", "drop", "single_threshold", "threshold", "baseline"]):
        print(f"File match: {p}")

# Also search contents for "ablation" or "drop entropy" or "single-threshold"
print("\nSearching file contents for ablation terms...")
for p in Path("ml_model").rglob("*.py"):
    with open(p, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
        for term in ["ablat", "drop_", "drop ", "single_threshold", "destructive_activity_ratio", "80.43", "44.96", "62.02"]:
            if term in content.lower():
                print(f"Content match: {term} in {p}")
