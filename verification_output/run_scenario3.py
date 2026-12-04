# Run Scenario 3 and print the four input scores and results
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ml_model.risk_engine import (
    evaluate_risk, calculate_ml_evidence, calculate_filesystem_evidence,
    calculate_system_evidence, calculate_honeypot_evidence
)

benign_layer2 = {
    "features": {
        "files_created": 3,
        "files_modified": 4,
        "files_deleted": 0,
        "files_renamed": 0,
        "modifications_per_second": 0.2,
        "deletions_per_second": 0.0,
        "renames_per_second": 0.0,
        "destructive_activity_ratio": 0.0,
        "average_entropy": 4.0,
        "maximum_entropy": 4.2,
        "unique_files_affected": 3,
    }
}

benign_layer6a = {
    "vssadmin_detected": False,
    "vss_activity_detected": False,
    "suspicious_process_activity": False,
    "system_activity_detected": False,
}

layer6b = {
    "suspicious_activity": True,
    "honeypot_activity_detected": True,
    "events_observed": 1,
    "files_modified": 1,
}

pred = {
    "classification": "SAFE",
    "probability": 0.55,
    "ransomware_probability": 0.55,
}

ml_ev = calculate_ml_evidence(pred)
fs_ev = calculate_filesystem_evidence(benign_layer2)
sys_ev = calculate_system_evidence(benign_layer6a)
hp_ev = calculate_honeypot_evidence(layer6b)

res = evaluate_risk(
    layer2=benign_layer2,
    prediction=pred,
    layer6a=benign_layer6a,
    layer6b=layer6b
)

print("SCENARIO 3 SCORES:")
print("ML Score:", ml_ev["score"])
print("Filesystem Score:", fs_ev["score"])
print("System Score:", sys_ev["score"])
print("Honeypot Score:", hp_ev["score"])
print("Weighted Score:", res["risk_score"])
print("Risk Level before override:", "LOW" if res["risk_score"]<=24 else ("GUARDED" if res["risk_score"]<=49 else "HIGH"))
print("Final Risk Level (after escalation override):", res["risk_level"])
print("Decision:", res["decision"])
print("Reasons:", res["reasons"])
