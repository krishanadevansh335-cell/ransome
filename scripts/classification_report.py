"""
C7.1-C7.3 Classification Report & CI Gate.

Runs the classification test suite (`-m "classification and not slow and not live"`),
computes per-type precision/recall/F1 and confusion matrix over `rule_classifier.json`,
reads `baseline_metrics.json`, and writes deterministic `REPORT.json` & `REPORT.md`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.triage_engine import RansomwareType, classify_ransomware_type

CLASS_DIR = PROJECT_ROOT / "tests" / "classification"
FIXTURES_PATH = CLASS_DIR / "fixtures" / "rule_classifier.json"
BASELINE_PATH = CLASS_DIR / "baseline_metrics.json"


def compute_rule_metrics() -> dict:
    fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    labels = [m.value for m in RansomwareType]
    matrix = {exp: {pred: 0 for pred in labels} for exp in labels}
    by_tag = defaultdict(int)

    for fx in fixtures:
        for tag in fx.get("tags", []):
            by_tag[tag] += 1
        inp = fx["input"]
        pred = classify_ransomware_type(
            features=inp.get("features"),
            evidence_bundle=inp.get("evidence_bundle"),
            alert=inp.get("alert"),
        )["ransomware_type"]
        exp = fx["expected"]["ransomware_type"]
        matrix[exp][pred] += 1

    per_type = {}
    for lbl in labels:
        tp = matrix[lbl][lbl]
        fp = sum(matrix[other][lbl] for other in labels if other != lbl)
        fn = sum(matrix[lbl][other] for other in labels if other != lbl)
        prec = round(tp / max(1, tp + fp), 4)
        rec = round(tp / max(1, tp + fn), 4)
        f1 = round((2 * prec * rec) / max(1e-9, prec + rec), 4) if (prec + rec) > 0 else 0.0
        per_type[lbl] = {"tp": tp, "fp": fp, "fn": fn, "precision": prec, "recall": rec, "f1": f1}

    return {
        "total_fixtures": len(fixtures),
        "by_tag": dict(sorted(by_tag.items())),
        "per_type": per_type,
        "confusion_matrix": matrix,
    }


def main() -> int:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-m", "classification and not slow and not live", "tests/classification"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
    )
    rule_metrics = compute_rule_metrics()
    ml_baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))

    report = {
        "pytest_exit_code": proc.returncode,
        "rule_classifier": rule_metrics,
        "ml_baseline": ml_baseline,
        "xfails": [
            {
                "test": "tests/classification/test_ml_contract.py::test_c3_3_burst_window_sensitivity",
                "defect_id": "F2.3/P2.2",
                "doc": "docs/findings/folder_check_safe_verdict.md",
            }
        ],
        "not_specified_metamorphic": [
            "Adding benign background traffic without changing burst ratios (not specified by rule intent)"
        ],
    }

    (CLASS_DIR / "REPORT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# ARGUS Classification Report",
        "",
        f"- **Pytest Exit Code:** `{proc.returncode}`",
        f"- **Rule Classifier Fixtures:** `{rule_metrics['total_fixtures']}`",
        "",
        "## Rule Classifier Precision / Recall / F1",
        "",
        "| Type | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for lbl, m in rule_metrics["per_type"].items():
        lines.append(f"| {lbl} | {m['tp']} | {m['fp']} | {m['fn']} | {m['precision']} | {m['recall']} | {m['f1']} |")

    lines.extend([
        "",
        "## ML Baseline (Frozen Black-Box)",
        "",
        f"- **Confusion Matrix:** `{ml_baseline['confusion_matrix']}`",
        f"- **Recall:** `{ml_baseline['recall']}` | **FPR:** `{ml_baseline['false_positive_rate']}`",
        "",
        "## Strict Xfails",
        "",
        "| Test | Defect ID | Doc |",
        "| --- | --- | --- |",
        "| `test_c3_3_burst_window_sensitivity` | `F2.3/P2.2` | `docs/findings/folder_check_safe_verdict.md` |",
    ])
    (CLASS_DIR / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(proc.stdout.strip())
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
