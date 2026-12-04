# Check validation_model_comparison.csv in ml_model/processed/layer3_training
import pandas as pd
from pathlib import Path

p = Path("ml_model/processed/layer3_training/validation_model_comparison.csv")
if p.exists():
    df = pd.read_csv(p)
    print("=== validation_model_comparison.csv ===")
    print(df.to_string())
