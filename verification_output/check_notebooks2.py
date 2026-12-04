from pathlib import Path
import json

for nb_path in Path("ml_model/dataset/MLRan/6_experiments").glob("*.ipynb"):
    with open(nb_path, "r", encoding="utf-8") as f:
        nb = json.load(f)
        txt = json.dumps(nb)
        for term in ["3897", "3,897", "2922", "2,922", "4880", "4,880", "3905", "975"]:
            if term in txt:
                print(f"Term '{term}' found in notebook {nb_path.name}")
