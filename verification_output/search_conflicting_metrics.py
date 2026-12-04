# Search for where "97.14", "96.97", "97.30" come from
from pathlib import Path

target_strs = ["97.14", "96.97", "97.30", "98.45"]
matches = []
for p in Path(".").rglob("*"):
    if any(k in str(p) for k in [".venv", "node_modules", ".git", "verification_output"]):
        continue
    if p.suffix in [".joblib", ".pkl", ".png", ".jpg", ".exe", ".bin", ".woff", ".woff2", ".pdf"]:
        continue
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                for ts in target_strs:
                    if ts in line:
                        matches.append((ts, str(p), idx, line.strip()))
    except Exception:
        pass

print(f"Total matches for 97.14, 96.97, 97.30, 98.45: {len(matches)}")
for ts, fp, ln, txt in matches[:50]:
    print(f"[{ts}] {fp}:{ln} -> {txt[:120]}")
