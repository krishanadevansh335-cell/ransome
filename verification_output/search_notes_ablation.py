# Search ransomware_notes and docs for ablation and single-threshold
from pathlib import Path

for folder in ["ransomware_notes", "docs"]:
    for p in Path(folder).rglob("*"):
        if p.suffix in [".txt", ".md", ".json", ".csv"]:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                for term in ["ablat", "drop entropy", "destructive_activity_ratio", "single-threshold", "44.96", "80.43", "62.02"]:
                    if term in content.lower():
                        print(f"Match '{term}' in {p}")
