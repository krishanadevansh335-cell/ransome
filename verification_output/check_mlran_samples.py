# Check original MLRan files and why 3,897 differs from 4,800+
import pandas as pd
from pathlib import Path

train_p = Path("ml_model/dataset/MLRan/6_experiments/FS_MLRan_Datasets/MLRan_X_train_RFE.csv")
test_p = Path("ml_model/dataset/MLRan/6_experiments/FS_MLRan_Datasets/MLRan_X_test_RFE.csv")

print("Checking MLRan_X_train_RFE.csv and test...")
df_tr = pd.read_csv(train_p)
df_te = pd.read_csv(test_p)
print(f"Train shape: {df_tr.shape}")
print(f"Test shape: {df_te.shape}")
print(f"Total rows: {len(df_tr) + len(df_te)}")

# Check metadata files in MLRan
meta_p = Path("ml_model/dataset/MLRan/2_collected_samples_metadata/mlran_dataset_metadata.csv")
if meta_p.exists():
    df_meta = pd.read_csv(meta_p)
    print(f"Metadata total rows: {len(df_meta)}")
    print(f"Metadata columns: {list(df_meta.columns)}")
    if "sample_type" in df_meta.columns:
        print("Metadata sample_type distribution:\n", df_meta["sample_type"].value_counts())

# Check 0_2_Train_Test_Split_by_Type.ipynb or README in 6_experiments
exp_readme = Path("ml_model/dataset/MLRan/6_experiments/README.md")
if exp_readme.exists():
    with open(exp_readme, "r", encoding="utf-8") as f:
        print("=== 6_experiments/README.md ===")
        print(f.read())
