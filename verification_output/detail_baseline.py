# Let's inspect the baseline in detail
import pandas as pd
from sklearn.metrics import confusion_matrix

train_df = pd.read_csv("ml_model/processed/layer2_prepared/train_metadata.csv")
val_df = pd.read_csv("ml_model/processed/layer2_prepared/validation_metadata.csv")
test_df = pd.read_csv("ml_model/processed/layer2_prepared/test_metadata.csv")
train_val_df = pd.concat([train_df, val_df], ignore_index=True)

th = 0.0391822827938671
print("Threshold value:", th)

# What are the unique non-zero values of destructive_activity_ratio?
print("Unique values of destructive_activity_ratio in train_val:")
print(train_val_df["destructive_activity_ratio"].value_counts().head(10))

print("\nConfusion matrix on train+val (pred = x >= th):")
pred_tv = (train_val_df["destructive_activity_ratio"] >= th).astype(int)
print(confusion_matrix(train_val_df["label"], pred_tv))
# Acc = (15+70 benign? What are benign labels?)
print("Train+val labels count:", train_val_df["label"].value_counts().to_dict())

print("\nConfusion matrix on test (pred = x >= th):")
pred_te = (test_df["destructive_activity_ratio"] >= th).astype(int)
cm_te = confusion_matrix(test_df["label"], pred_te)
print(cm_te)
tn, fp, fn, tp = cm_te.ravel()
print(f"Test TN={tn}, FP={fp}, FN={fn}, TP={tp}")
print(f"Test Accuracy: {(tn+tp)/(tn+fp+fn+tp):.4f} ({tn+tp}/129 = {(tn+tp)/129*100:.2f}%)")
print(f"Test Recall: {tp/(tp+fn):.4f} ({tp}/99 = {tp/99*100:.2f}%)")
print(f"Test Specificity: {tn/(tn+fp):.4f} ({tn}/30 = {tn/30*100:.2f}%)")
