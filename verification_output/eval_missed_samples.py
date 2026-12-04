# Check if R00016 and R00017 have stored filesystem, system and honeypot scores
import pandas as pd
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

test_meta = pd.read_csv("ml_model/processed/layer2_prepared/test_metadata.csv")
r16 = test_meta[test_meta["sample_id"] == "R00016"]
r17 = test_meta[test_meta["sample_id"] == "R00017"]

print("R00016 columns:", list(r16.columns))
print("R00016 data:", r16.to_dict(orient="records")[0])
print("\nR00017 data:", r17.to_dict(orient="records")[0])

# Notice: test_metadata.csv contains the Layer 2 filesystem and system process features!
# Does it contain Layer 6a (VSS/shadow copy) or Layer 6b (Honeypot)?
# Let's check all columns of test_metadata:
print("\nAny layer6a/6b columns in test_metadata?", [c for c in test_meta.columns if "vss" in c or "honey" in c])

# Now let's calculate risk score using evaluate_risk:
# Layer 2 features from test_metadata:
from ml_model.risk_engine import evaluate_risk, calculate_filesystem_evidence, calculate_ml_evidence

for sid, row_df, proba in [("R00016", r16, 0.648), ("R00017", r17, 0.606)]:
    row = row_df.to_dict(orient="records")[0]
    l2_dict = {"features": row}
    pred_dict = {
        "classification": "SAFE",
        "probability": proba,
        "ransomware_probability": proba
    }
    # Case A: If system (6a) and honeypot (6b) are benign / inactive (not stored in dataset):
    res_default = evaluate_risk(
        layer2=l2_dict,
        prediction=pred_dict,
        layer6a={},
        layer6b={}
    )
    print(f"\n--- {sid} (proba={proba}) with default/empty 6a and 6b ---")
    print(f"ML Score: {res_default['evidence']['layer3_ml']['score']}")
    print(f"Filesystem Score: {res_default['evidence']['layer2_filesystem']['score']}")
    print(f"System Score: {res_default['evidence']['layer6a_system']['score']}")
    print(f"Honeypot Score: {res_default['evidence']['layer6b_honeypot']['score']}")
    print(f"Final Weighted Risk Score: {res_default['risk_score']}")
    print(f"Risk Level: {res_default['risk_level']}")
    print(f"Decision: {res_default['decision']}")
