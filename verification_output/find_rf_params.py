# Find hyperparameters in train_model.py
with open("ml_model/train_model.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, l in enumerate(lines):
    if "RandomForestClassifier(" in l or "n_estimators" in l:
        print(f"Around line {i+1}:")
        for j in range(max(0, i-5), min(len(lines), i+30)):
            print(f"  {j+1}: {lines[j].rstrip()}")
        break
