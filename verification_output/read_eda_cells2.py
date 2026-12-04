import json
from pathlib import Path

for nb_name in ["0_1_EDA.ipynb", "3_Features_XAI.ipynb"]:
    nb_path = Path("ml_model/dataset/MLRan/6_experiments") / nb_name
    with open(nb_path, "r", encoding="utf-8") as f:
        nb = json.load(f)
    print(f"=== {nb_name} ===")
    for cell_idx, cell in enumerate(nb.get("cells", [])):
        txt = json.dumps(cell)
        if "3897" in txt or "2922" in txt:
            print(f"Cell {cell_idx}:")
            print(txt[:400])
