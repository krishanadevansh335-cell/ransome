# Read prepare_layer2_dataset.py lines 130 to 220
with open("ml_model/prepare_layer2_dataset.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
for i in range(129, min(220, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")
