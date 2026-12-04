# Complete latency / resource search
from pathlib import Path

target_numbers = ["28.6", "6.4", "3.18", "0.84", "12.45", "9.82", "18.60", "1,250", "1250", "84.2", "118.5"]

matches = []
for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git", "verification_output"]):
        continue
    if p.suffix in [".joblib", ".pkl", ".png", ".jpg", ".exe", ".bin", ".woff", ".woff2"]:
        continue
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                for num in target_numbers:
                    if num in line:
                        matches.append((num, str(p), idx, line.strip()))
    except Exception:
        pass

print(f"Total latency/resource number matches: {len(matches)}")
for m in matches:
    print(f"[{m[0]}] {m[1]}:{m[2]} -> {m[3][:120]}")
