# Search tests and risk_engine.py for self-tests with 0.55 probability
from pathlib import Path

for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git"]):
        continue
    if p.suffix in [".py", ".json", ".txt"]:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                if "0.55" in line or "55" in line and "ml" in line.lower():
                    if "risk" in str(p).lower() or "alert" in str(p).lower() or "test" in str(p).lower():
                        print(f"{p}:{idx} -> {line.strip()[:100]}")
