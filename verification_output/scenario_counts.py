# Analyze counts per scenario in train, val, test from X_train_33.csv or prepared metadata
import pandas as pd

train_meta = pd.read_csv("ml_model/processed/layer2_prepared/train_metadata.csv")
val_meta = pd.read_csv("ml_model/processed/layer2_prepared/validation_metadata.csv")
test_meta = pd.read_csv("ml_model/processed/layer2_prepared/test_metadata.csv")

print("TRAIN SCENARIOS:")
print(train_meta.groupby(["source", "scenario_name", "label"]).size())
print("\nTotal train:", len(train_meta))

print("\nVALIDATION SCENARIOS:")
print(val_meta.groupby(["source", "scenario_name", "label"]).size())
print("\nTotal validation:", len(val_meta))

print("\nTEST SCENARIOS:")
print(test_meta.groupby(["source", "scenario_name", "label"]).size())
print("\nTotal test:", len(test_meta))
