# Search for 15 trials, 500 operations across whole repo
from pathlib import Path
import re

print("Searching for 'trial' or '500' across repo...")
for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git", "verification_output", "processed"]):
        continue
    if p.suffix in [".joblib", ".pkl", ".png", ".jpg", ".exe", ".bin", ".woff", ".woff2", ".pdf"]:
        continue
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                l_lower = line.lower()
                if "500" in l_lower and any(w in l_lower for w in ["op", "file", "event", "action"]):
                    print(f"[500 ops] {p}:{idx} -> {line.strip()[:100]}")
                if "15" in l_lower and any(w in l_lower for w in ["trial", "repetition", "run"]):
                    print(f"[15 trials] {p}:{idx} -> {line.strip()[:100]}")
    except Exception:
        pass
