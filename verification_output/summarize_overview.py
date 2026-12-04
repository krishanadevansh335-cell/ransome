# Detailed examination script
import os
import sys
import json
from pathlib import Path

out_dir = Path("verification_output")

with open(out_dir / "exploration_overview.json", "r", encoding="utf-8") as f:
    overview = json.load(f)

print("Overview summary:")
print(f"  MLRan files found: {len(overview['mlran_files'])}")
print(f"  Flask routes found: {len(overview['routes'])}")
print(f"  SocketIO events found: {len(overview['socket_events'])}")
print(f"  Dataset scripts found: {len(overview['dataset_scripts'])}")
print(f"  Ablation files found: {len(overview['ablation_files'])}")
print(f"  Bench files found: {len(overview['bench_files'])}")
print(f"  Metrics search matches: {len(overview['metrics_search'])}")

with open(out_dir / "routes_list.txt", "w", encoding="utf-8") as f:
    for r in overview["routes"]:
        f.write(f"{r['file']}:{r['line']}  {r['text']}\n")

with open(out_dir / "metrics_matches.txt", "w", encoding="utf-8") as f:
    for m in overview["metrics_search"]:
        f.write(f"[{m['target']}] {m['file']}:{m['line']}  {m['text']}\n")

print("Wrote routes_list.txt and metrics_matches.txt")
