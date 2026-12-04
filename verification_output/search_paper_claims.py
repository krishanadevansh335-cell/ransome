# Let's search for "62.02" or "61.62" across all files in the repo!
from pathlib import Path

target_terms = ["62.02", "61.62", "44.96", "80.43", "ablation", "destructive-activity", "drop entropy", "single-threshold"]

matches = []
for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git", "verification_output"]):
        continue
    if p.suffix in [".joblib", ".pkl", ".png", ".jpg", ".exe", ".bin", ".woff", ".woff2"]:
        continue
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                for t in target_terms:
                    if t.lower() in line.lower():
                        matches.append((t, str(p), idx, line.strip()))
    except Exception:
        pass

print(f"Total matches: {len(matches)}")
for m in matches:
    print(f"[{m[0]}] {m[1]}:{m[2]} -> {m[3][:120]}")
