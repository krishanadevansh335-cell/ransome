from pathlib import Path
import pandas as pd


# ============================================================
# PATHS
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent

DATASET_DIR = (
    SCRIPT_DIR
    / "dataset"
    / "MLRan"
    / "6_experiments"
    / "FS_MLRan_Datasets"
)

TRAIN_FILE = DATASET_DIR / "MLRan_X_train_RFE.csv"
TEST_FILE = DATASET_DIR / "MLRan_X_test_RFE.csv"

PROCESSED_DIR = SCRIPT_DIR / "processed"

PROCESSED_DIR.mkdir(exist_ok=True)


# ============================================================
# METADATA COLUMNS
# ============================================================

METADATA_COLUMNS = [
    "sample_id",
    "sample_type",
    "family_label",
    "type_label"
]


# ============================================================
# START
# ============================================================

print("=" * 70)
print("MLRan PREPROCESSING PIPELINE")
print("=" * 70)


# ============================================================
# 1. CHECK DATASET FILES
# ============================================================

print("\n[1] Checking dataset files...")

if not TRAIN_FILE.exists():
    raise FileNotFoundError(
        f"Training dataset not found:\n{TRAIN_FILE}"
    )

if not TEST_FILE.exists():
    raise FileNotFoundError(
        f"Testing dataset not found:\n{TEST_FILE}"
    )

print("Training file found:", TRAIN_FILE)
print("Testing file found :", TEST_FILE)


# ============================================================
# 2. LOAD DATASETS
# ============================================================

print("\n[2] Loading datasets...")

train = pd.read_csv(TRAIN_FILE)
test = pd.read_csv(TEST_FILE)

print("Training dataset loaded.")
print("Testing dataset loaded.")


# ============================================================
# 3. IDENTIFY FEATURES AND TARGET
# ============================================================

print("\n[3] Separating features and target...")

for column in METADATA_COLUMNS:
    if column not in train.columns:
        raise ValueError(
            f"Required column '{column}' is missing from training data."
        )

    if column not in test.columns:
        raise ValueError(
            f"Required column '{column}' is missing from testing data."
        )


# Behavioral features = everything except metadata
FEATURE_COLUMNS = [
    column
    for column in train.columns
    if column not in METADATA_COLUMNS
]


X_train = train[FEATURE_COLUMNS].copy()
X_test = test[FEATURE_COLUMNS].copy()

y_train = train["sample_type"].copy()
y_test = test["sample_type"].copy()


print("Behavioral features:", len(FEATURE_COLUMNS))
print("Training samples   :", len(X_train))
print("Testing samples    :", len(X_test))


# ============================================================
# 4. VERIFY FEATURE CONSISTENCY
# ============================================================

print("\n[4] Checking feature consistency...")

if list(X_train.columns) != list(X_test.columns):
    raise ValueError(
        "Training and testing feature columns do not match."
    )

print("Train/test feature columns match exactly.")


# ============================================================
# 5. VERIFY FEATURE VALUES
# ============================================================

print("\n[5] Checking behavioral feature values...")

train_values = set(X_train.values.flatten())
test_values = set(X_test.values.flatten())

all_values = train_values.union(test_values)

print("Values found:", sorted(all_values))

if not all_values.issubset({0, 1}):
    raise ValueError(
        "Behavioral features contain values other than 0 and 1."
    )

print("All behavioral features are binary (0/1).")


# ============================================================
# 6. VERIFY TARGET VALUES
# ============================================================

print("\n[6] Checking target values...")

target_values = set(y_train.unique()).union(
    set(y_test.unique())
)

print("sample_type values:", sorted(target_values))

if not target_values.issubset({0, 1}):
    raise ValueError(
        "sample_type contains unexpected target values."
    )

print("Target confirmed:")
print("0 = Goodware")
print("1 = Ransomware")


# ============================================================
# 7. CHECK MISSING VALUES
# ============================================================

print("\n[7] Checking missing values...")

if X_train.isnull().sum().sum() != 0:
    raise ValueError("Missing values found in X_train.")

if X_test.isnull().sum().sum() != 0:
    raise ValueError("Missing values found in X_test.")

if y_train.isnull().sum() != 0:
    raise ValueError("Missing values found in y_train.")

if y_test.isnull().sum() != 0:
    raise ValueError("Missing values found in y_test.")

print("No missing values found.")


# ============================================================
# 8. CHECK DUPLICATES
# ============================================================

print("\n[8] Checking duplicate samples...")

if train["sample_id"].duplicated().sum() != 0:
    raise ValueError("Duplicate sample IDs found in training data.")

if test["sample_id"].duplicated().sum() != 0:
    raise ValueError("Duplicate sample IDs found in testing data.")

print("No duplicate sample IDs found.")


# ============================================================
# 9. CHECK TRAIN/TEST ID OVERLAP
# ============================================================

print("\n[9] Checking train/test sample overlap...")

train_ids = set(train["sample_id"])
test_ids = set(test["sample_id"])

overlap = train_ids.intersection(test_ids)

print("Overlapping sample IDs:", len(overlap))

if overlap:
    raise ValueError(
        "Some sample IDs appear in both training and testing datasets."
    )

print("No train/test sample overlap detected.")


# ============================================================
# 10. SAVE PROCESSED DATA
# ============================================================

print("\n[10] Saving processed datasets...")

X_train_file = PROCESSED_DIR / "X_train.csv"
X_test_file = PROCESSED_DIR / "X_test.csv"
y_train_file = PROCESSED_DIR / "y_train.csv"
y_test_file = PROCESSED_DIR / "y_test.csv"

X_train.to_csv(X_train_file, index=False)
X_test.to_csv(X_test_file, index=False)

y_train.to_csv(
    y_train_file,
    index=False,
    header=["sample_type"]
)

y_test.to_csv(
    y_test_file,
    index=False,
    header=["sample_type"]
)


# ============================================================
# 11. SAVE FEATURE NAMES
# ============================================================

FEATURE_NAMES_FILE = PROCESSED_DIR / "feature_names.txt"

with open(FEATURE_NAMES_FILE, "w", encoding="utf-8") as file:
    for feature in FEATURE_COLUMNS:
        file.write(str(feature) + "\n")


# ============================================================
# 12. FINAL SUMMARY
# ============================================================

print("\n" + "=" * 70)
print("PREPROCESSING COMPLETE")
print("=" * 70)

print("\nTraining:")
print("  X_train shape:", X_train.shape)
print("  y_train shape:", y_train.shape)

print("\nTesting:")
print("  X_test shape :", X_test.shape)
print("  y_test shape :", y_test.shape)

print("\nFeatures:", len(FEATURE_COLUMNS))

print("\nTarget distribution:")

print("\nTraining:")
print(y_train.value_counts().sort_index())

print("\nTesting:")
print(y_test.value_counts().sort_index())

print("\nFiles created:")

print(" ", X_train_file)
print(" ", X_test_file)
print(" ", y_train_file)
print(" ", y_test_file)
print(" ", FEATURE_NAMES_FILE)

print("\nTarget meaning:")
print("  0 = Goodware")
print("  1 = Ransomware")

print("\nNext stage:")
print("  Train and evaluate ML models")

print("=" * 70)