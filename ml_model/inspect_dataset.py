import pandas as pd
from pathlib import Path


# ============================================================
# 1. FIND THE DATASET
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


print("=" * 70)
print("MLRan DATASET INSPECTION")
print("=" * 70)

print("\nDataset directory:")
print(DATASET_DIR)

print("\nChecking files...")

if not TRAIN_FILE.exists():
    print("\nERROR: Training dataset not found!")
    print("Expected:")
    print(TRAIN_FILE)
    raise FileNotFoundError(TRAIN_FILE)

if not TEST_FILE.exists():
    print("\nERROR: Test dataset not found!")
    print("Expected:")
    print(TEST_FILE)
    raise FileNotFoundError(TEST_FILE)

print("Training file found:")
print(TRAIN_FILE)

print("\nTest file found:")
print(TEST_FILE)


# ============================================================
# 2. LOAD THE DATASET
# ============================================================

print("\n" + "=" * 70)
print("LOADING DATASET")
print("=" * 70)

train = pd.read_csv(TRAIN_FILE)
test = pd.read_csv(TEST_FILE)

print("\nTraining dataset loaded successfully.")
print("Test dataset loaded successfully.")


# ============================================================
# 3. BASIC DATASET INFORMATION
# ============================================================

print("\n" + "=" * 70)
print("BASIC INFORMATION")
print("=" * 70)

print("\nTRAINING DATASET")
print("-" * 70)

print("Rows:", len(train))
print("Columns:", len(train.columns))

print("\nTEST DATASET")
print("-" * 70)

print("Rows:", len(test))
print("Columns:", len(test.columns))


# ============================================================
# 4. SHOW COLUMN NAMES
# ============================================================

print("\n" + "=" * 70)
print("COLUMN INFORMATION")
print("=" * 70)

print("\nFirst 15 columns:")
for column in train.columns[:15]:
    print(column)

print("\nLast 15 columns:")
for column in train.columns[-15:]:
    print(column)


# ============================================================
# 5. IDENTIFY IMPORTANT COLUMNS
# ============================================================

print("\n" + "=" * 70)
print("TARGET / IDENTIFIER COLUMNS")
print("=" * 70)

important_columns = [
    "sample_id",
    "sample_type",
    "family_label",
    "type_label"
]

for column in important_columns:
    if column in train.columns:
        print(f"{column}: FOUND")
    else:
        print(f"{column}: NOT FOUND")


# ============================================================
# 6. SAMPLE TYPE DISTRIBUTION
# ============================================================

print("\n" + "=" * 70)
print("SAMPLE TYPE DISTRIBUTION")
print("=" * 70)

if "sample_type" in train.columns:

    print("\nTRAINING DATASET:")
    print(train["sample_type"].value_counts().sort_index())

    print("\nTEST DATASET:")
    print(test["sample_type"].value_counts().sort_index())


# ============================================================
# 7. TYPE LABEL DISTRIBUTION
# ============================================================

print("\n" + "=" * 70)
print("RANSOMWARE TYPE LABEL DISTRIBUTION")
print("=" * 70)

if "type_label" in train.columns:

    print("\nTRAINING DATASET:")
    print(train["type_label"].value_counts().sort_index())

    print("\nTEST DATASET:")
    print(test["type_label"].value_counts().sort_index())


# ============================================================
# 8. FAMILY LABEL DISTRIBUTION
# ============================================================

print("\n" + "=" * 70)
print("RANSOMWARE FAMILY LABEL DISTRIBUTION")
print("=" * 70)

if "family_label" in train.columns:

    print("\nTRAINING DATASET:")
    print(train["family_label"].value_counts().sort_index())

    print("\nTEST DATASET:")
    print(test["family_label"].value_counts().sort_index())


# ============================================================
# 9. MISSING VALUES
# ============================================================

print("\n" + "=" * 70)
print("MISSING VALUE CHECK")
print("=" * 70)

train_missing = train.isnull().sum().sum()
test_missing = test.isnull().sum().sum()

print("\nTotal missing values in training dataset:", train_missing)
print("Total missing values in test dataset:", test_missing)


# ============================================================
# 10. DUPLICATE CHECK
# ============================================================

print("\n" + "=" * 70)
print("DUPLICATE CHECK")
print("=" * 70)

train_duplicates = train.duplicated().sum()
test_duplicates = test.duplicated().sum()

print("\nDuplicate rows in training dataset:", train_duplicates)
print("Duplicate rows in test dataset:", test_duplicates)


# ============================================================
# 11. FEATURE COUNT
# ============================================================

print("\n" + "=" * 70)
print("FEATURE COUNT")
print("=" * 70)

metadata_columns = [
    "sample_id",
    "sample_type",
    "family_label",
    "type_label"
]

feature_columns = [
    column
    for column in train.columns
    if column not in metadata_columns
]

print("\nMetadata columns:", len(metadata_columns))
print("Feature columns:", len(feature_columns))
print("Total columns:", len(train.columns))


# ============================================================
# 12. FEATURE VALUE CHECK
# ============================================================

print("\n" + "=" * 70)
print("FEATURE VALUE CHECK")
print("=" * 70)

if len(feature_columns) > 0:

    feature_data = train[feature_columns]

    print("\nFirst 10 feature columns:")
    print(feature_columns[:10])

    print("\nUnique values found in first 10 features:")

    for column in feature_columns[:10]:
        values = train[column].dropna().unique()

        print(
            f"{column}: "
            f"{len(values)} unique values -> "
            f"{values[:10]}"
        )


# ============================================================
# 13. DATA TYPES
# ============================================================

print("\n" + "=" * 70)
print("DATA TYPES")
print("=" * 70)

print("\nData types of important columns:")

for column in important_columns:

    if column in train.columns:
        print(
            f"{column}: "
            f"{train[column].dtype}"
        )


# ============================================================
# 14. CHECK TRAIN / TEST SAMPLE IDs
# ============================================================

print("\n" + "=" * 70)
print("TRAIN / TEST SAMPLE ID CHECK")
print("=" * 70)

if "sample_id" in train.columns and "sample_id" in test.columns:

    train_ids = set(train["sample_id"])
    test_ids = set(test["sample_id"])

    overlap = train_ids.intersection(test_ids)

    print("\nTraining sample IDs:", len(train_ids))
    print("Test sample IDs:", len(test_ids))
    print("Overlapping sample IDs:", len(overlap))

    if len(overlap) == 0:
        print("GOOD: No sample ID overlap detected.")

    else:
        print("WARNING: Sample IDs appear in both train and test datasets.")


# ============================================================
# 15. DISPLAY FIRST ROW
# ============================================================

print("\n" + "=" * 70)
print("FIRST TRAINING SAMPLE")
print("=" * 70)

print("\nSample ID:")

if "sample_id" in train.columns:
    print(train.iloc[0]["sample_id"])

print("\nSample type:")

if "sample_type" in train.columns:
    print(train.iloc[0]["sample_type"])

print("\nFamily label:")

if "family_label" in train.columns:
    print(train.iloc[0]["family_label"])

print("\nType label:")

if "type_label" in train.columns:
    print(train.iloc[0]["type_label"])


# ============================================================
# 16. FINAL SUMMARY
# ============================================================

print("\n" + "=" * 70)
print("FINAL DATASET SUMMARY")
print("=" * 70)

print("\nTraining samples:", len(train))
print("Test samples:", len(test))
print("Total samples:", len(train) + len(test))

print("Total columns:", len(train.columns))
print("Feature columns:", len(feature_columns))

if "sample_type" in train.columns:

    print("\nTraining sample types:")
    print(train["sample_type"].value_counts().sort_index())

if "type_label" in train.columns:

    print("\nTraining type labels:")
    print(train["type_label"].value_counts().sort_index())

print("\nDataset inspection completed successfully.")

print("=" * 70)