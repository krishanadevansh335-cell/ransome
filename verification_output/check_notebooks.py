# Look for 3897 as a sample count vs feature ID / float
import pandas as pd

# Check what 3897 is in those files:
# For example, in MLRan_labels.csv or sampleids
df_labels = pd.read_csv("ml_model/dataset/MLRan/6_experiments/FS_MLRan_Datasets/MLRan_labels.csv")
print("MLRan_labels shape:", df_labels.shape)
print("sample_id min and max:", df_labels["sample_id"].min(), df_labels["sample_id"].max())

# Let's check 4880 * 0.8 = 3904 (3905 train, 975 test).
# Notice: 3905 is train, 975 is test. 3905 + 975 = 4880!
# Exactly an 80/20 split of 4,880 samples!
# Where would "3,897 samples, 75/25 split (2,922 / 975)" come from?
# 2922 + 975 = 3897!
# 2922 / 3897 = 0.7498 (75%)!
# 975 / 3897 = 0.2502 (25%)!
# But in this repo, X_test is 975, but X_train is 3,905!
# Let's check if 2922 or 3897 appears in any jupyter notebook in MLRan!
import json
for nb_path in Path("ml_model/dataset/MLRan/6_experiments").glob("*.ipynb"):
    with open(nb_path, "r", encoding="utf-8") as f:
        nb = json.load(f)
        txt = json.dumps(nb)
        if "3897" in txt or "3,897" in txt or "2922" in txt or "2,922" in txt:
            print(f"MATCH IN NOTEBOOK: {nb_path.name}")
