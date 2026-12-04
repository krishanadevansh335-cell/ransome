import json
from pathlib import Path

# Look at 0_1_EDA.ipynb and 3_Features_XAI.ipynb where 3897 appears
for nb_name in ["0_1_EDA.ipynb", "3_Features_XAI.ipynb"]:
    nb_path = Path("ml_model/dataset/MLRan/6_experiments") / nb_name
    with open(nb_path, "r", encoding="utf-8") as f:
        nb = json.load(f)
    print(f"=== {nb_name} ===")
    for cell_idx, cell in enumerate(nb.get("cells", [])):
        src = "".join(cell.get("source", []))
        outs = "".join([str(o.get("text", "")) for o in cell.get("outputs", [])])
        if "3897" in src or "3897" in outs or "2922" in src or "2922" in outs:
            print(f"--- Cell {cell_idx} ({cell.get('cell_type')}) ---")
            print("SOURCE:\n", src[:500])
            if outs:
                print("OUTPUT:\n", outs[:500])
