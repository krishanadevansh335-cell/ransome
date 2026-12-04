# Read generate_layer2_dataset.py and prepare_layer2_dataset.py lines 60-160
with open("ml_model/generate_layer2_dataset.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
print("=== generate_layer2_dataset.py lines 70-160 ===")
for i in range(70, min(160, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")

with open("ml_model/prepare_layer2_dataset.py", "r", encoding="utf-8") as f:
    lines = f.readlines()
print("\n=== prepare_layer2_dataset.py lines 30-130 ===")
for i in range(30, min(130, len(lines))):
    print(f"{i+1}: {lines[i].rstrip()}")
