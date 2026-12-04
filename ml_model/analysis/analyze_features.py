"""
MLRan Feature Analysis
----------------------

Maps the 483 selected MLRan feature IDs to their actual
behavioral/API meanings and combines them with Random Forest
feature importance.

Input:
    dataset/MLRan/6_experiments/FS_MLRan_Datasets/
        RFE_selected_feature_names_dic.json

    models/
        feature_importance.csv

Output:
    analysis/
        feature_mapping.csv
        top_features_analysis.csv
        feature_behavior_summary.txt
"""

from pathlib import Path
import json
import re
import pandas as pd


# ============================================================
# PATH CONFIGURATION
# ============================================================

# ml_model/
BASE_DIR = Path(__file__).resolve().parent.parent

# MLRan feature mapping
FEATURE_MAPPING_FILE = (
    BASE_DIR
    / "dataset"
    / "MLRan"
    / "6_experiments"
    / "FS_MLRan_Datasets"
    / "RFE_selected_feature_names_dic.json"
)

# Random Forest feature importance
FEATURE_IMPORTANCE_FILE = (
    BASE_DIR
    / "models"
    / "feature_importance.csv"
)

# Output directory
OUTPUT_DIR = BASE_DIR / "analysis"

FEATURE_MAPPING_OUTPUT = OUTPUT_DIR / "feature_mapping.csv"
TOP_FEATURES_OUTPUT = OUTPUT_DIR / "top_features_analysis.csv"
SUMMARY_OUTPUT = OUTPUT_DIR / "feature_behavior_summary.txt"


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def print_header(title):
    print()
    print("=" * 70)
    print(title)
    print("=" * 70)


def classify_behavior(meaning):
    """
    Categorize a MLRan behavioral feature based on its
    textual/API description.

    This classification is heuristic. The original MLRan
    feature meaning from the JSON is preserved unchanged.
    """

    text = str(meaning).lower()

    if text.startswith("api:"):
        api = text[4:]

        if any(word in api for word in [
            "file",
            "directory",
            "createfile",
            "writefile",
            "readfile",
            "deletefile",
            "rename"
        ]):
            return "File / Directory API"

        if any(word in api for word in [
            "reg",
            "registry",
            "key"
        ]):
            return "Registry API"

        if any(word in api for word in [
            "process",
            "thread",
            "toolhelp",
            "openprocess",
            "createprocess"
        ]):
            return "Process / Thread API"

        if any(word in api for word in [
            "virtualmemory",
            "memory",
            "alloc",
            "protect"
        ]):
            return "Memory API"

        if any(word in api for word in [
            "service",
            "scmanager",
            "servicew"
        ]):
            return "Service API"

        if any(word in api for word in [
            "socket",
            "connect",
            "send",
            "recv",
            "internet",
            "http",
            "url",
            "dns"
        ]):
            return "Network API"

        if any(word in api for word in [
            "crypt",
            "encrypt",
            "decrypt"
        ]):
            return "Cryptography API"

        if any(word in api for word in [
            "system",
            "computer",
            "systeminfo",
            "getsystem",
            "getnative"
        ]):
            return "System Information API"

        if any(word in api for word in [
            "resource",
            "module",
            "library",
            "procedure",
            "ldr"
        ]):
            return "Module / Resource API"

        return "Other API"

    if any(word in text for word in [
        "registry",
        "regkey",
        "registry key"
    ]):
        return "Registry Behavior"

    if any(word in text for word in [
        "file",
        "directory"
    ]):
        return "File / Directory Behavior"

    if any(word in text for word in [
        "process",
        "thread"
    ]):
        return "Process / Thread Behavior"

    if any(word in text for word in [
        "network",
        "socket",
        "dns",
        "http",
        "tcp",
        "udp"
    ]):
        return "Network Behavior"

    if any(word in text for word in [
        "memory",
        "virtual memory"
    ]):
        return "Memory Behavior"

    return "Other"


def extract_api_name(meaning):
    """
    Extract the API name from values such as:

        API:NtProtectVirtualMemory

    Returns:

        NtProtectVirtualMemory
    """

    meaning = str(meaning)

    if meaning.startswith("API:"):
        return meaning[4:]

    return ""


# ============================================================
# MAIN ANALYSIS
# ============================================================

def main():

    print_header("MLRan FEATURE ANALYSIS")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # --------------------------------------------------------
    # [1] Check required files
    # --------------------------------------------------------

    print("\n[1] Checking required files...")

    if not FEATURE_MAPPING_FILE.exists():
        print("ERROR: Feature mapping JSON not found:")
        print(FEATURE_MAPPING_FILE)
        return

    print("✓ Feature mapping found:")
    print(FEATURE_MAPPING_FILE)

    if not FEATURE_IMPORTANCE_FILE.exists():
        print("\nERROR: Feature importance file not found:")
        print(FEATURE_IMPORTANCE_FILE)
        return

    print("✓ Feature importance found:")
    print(FEATURE_IMPORTANCE_FILE)

    # --------------------------------------------------------
    # [2] Load MLRan feature mapping
    # --------------------------------------------------------

    print("\n[2] Loading MLRan feature mapping...")

    try:
        with open(
            FEATURE_MAPPING_FILE,
            "r",
            encoding="utf-8"
        ) as f:
            feature_mapping = json.load(f)

    except Exception as e:
        print("ERROR loading JSON:")
        print(e)
        return

    print("✓ Feature mapping loaded.")

    print(
        f"Mapped feature IDs: {len(feature_mapping)}"
    )

    # --------------------------------------------------------
    # [3] Load Random Forest feature importance
    # --------------------------------------------------------

    print("\n[3] Loading Random Forest feature importance...")

    try:
        importance_df = pd.read_csv(FEATURE_IMPORTANCE_FILE)

    except Exception as e:
        print("ERROR loading feature importance:")
        print(e)
        return

    print("✓ Feature importance loaded.")

    print(
        f"Importance records: {len(importance_df)}"
    )

    print("\nDetected columns:")

    for column in importance_df.columns:
        print(f"  - {column}")

    # --------------------------------------------------------
    # [4] Normalize feature importance columns
    # --------------------------------------------------------

    print("\n[4] Preparing feature importance data...")

    # Expected format is normally:
    #
    # feature,importance
    #
    # But we make this robust against common naming variations.

    feature_column = None
    importance_column = None

    for column in importance_df.columns:

        normalized = column.lower().strip()

        if normalized in [
            "feature",
            "feature_id",
            "featureid",
            "feature_name"
        ]:
            feature_column = column

        if normalized in [
            "importance",
            "feature_importance",
            "importance_score"
        ]:
            importance_column = column

    if feature_column is None:
        print("ERROR: Could not identify feature column.")
        return

    if importance_column is None:
        print("ERROR: Could not identify importance column.")
        return

    importance_df = importance_df[
        [feature_column, importance_column]
    ].copy()

    importance_df.columns = [
        "feature_id",
        "importance"
    ]

    # Convert feature IDs to strings so they match JSON keys
    importance_df["feature_id"] = (
        importance_df["feature_id"]
        .astype(str)
        .str.strip()
    )

    importance_df["importance"] = pd.to_numeric(
        importance_df["importance"],
        errors="coerce"
    )

    importance_df = importance_df.dropna(
        subset=["importance"]
    )

    # --------------------------------------------------------
    # [5] Map feature IDs to behavioral meanings
    # --------------------------------------------------------

    print("\n[5] Mapping feature IDs to behavioral meanings...")

    importance_df["behavioral_meaning"] = (
        importance_df["feature_id"]
        .map(
            lambda feature_id:
            feature_mapping.get(
                feature_id,
                "UNKNOWN FEATURE"
            )
        )
    )

    importance_df["api_name"] = (
        importance_df["behavioral_meaning"]
        .apply(extract_api_name)
    )

    importance_df["behavior_category"] = (
        importance_df["behavioral_meaning"]
        .apply(classify_behavior)
    )

    # Rank by importance
    importance_df = importance_df.sort_values(
        by="importance",
        ascending=False
    ).reset_index(drop=True)

    importance_df.insert(
        0,
        "rank",
        range(1, len(importance_df) + 1)
    )

    print(
        f"✓ Successfully processed {len(importance_df)} features."
    )

    # --------------------------------------------------------
    # [6] Check mapping coverage
    # --------------------------------------------------------

    print("\n[6] Checking mapping coverage...")

    mapped_count = (
        importance_df["behavioral_meaning"]
        != "UNKNOWN FEATURE"
    ).sum()
    
    unknown_count = (
        importance_df["behavioral_meaning"]
        == "UNKNOWN FEATURE"
    ).sum()

    coverage = (
        mapped_count / len(importance_df) * 100
        if len(importance_df) > 0
        else 0
    )

    print(f"Mapped features : {mapped_count}")
    print(f"Unknown features: {unknown_count}")
    print(f"Mapping coverage: {coverage:.2f}%")

    if unknown_count == 0:
        print("✓ All feature IDs successfully mapped.")
    else:
        print(
            "⚠ Some feature IDs could not be mapped."
        )

    # --------------------------------------------------------
    # [7] Save complete mapping
    # --------------------------------------------------------

    print("\n[7] Saving complete feature mapping...")

    mapping_columns = [
        "rank",
        "feature_id",
        "importance",
        "behavioral_meaning",
        "api_name",
        "behavior_category"
    ]

    importance_df[
        mapping_columns
    ].to_csv(
        FEATURE_MAPPING_OUTPUT,
        index=False
    )

    print("✓ Complete mapping saved:")
    print(FEATURE_MAPPING_OUTPUT)

    # --------------------------------------------------------
    # [8] Top 30 features
    # --------------------------------------------------------

    print("\n[8] TOP 30 MOST IMPORTANT FEATURES")

    top_30 = importance_df.head(30).copy()

    top_30[
        mapping_columns
    ].to_csv(
        TOP_FEATURES_OUTPUT,
        index=False
    )

    print()

    for _, row in top_30.iterrows():

        print(
            f"{int(row['rank']):2d}. "
            f"{row['feature_id']:>10} | "
            f"{row['importance']:.6f} | "
            f"{row['behavior_category']:<25} | "
            f"{row['behavioral_meaning']}"
        )

    print("\n✓ Top 30 analysis saved:")
    print(TOP_FEATURES_OUTPUT)

    # --------------------------------------------------------
    # [9] Behavioral category analysis
    # --------------------------------------------------------

    print("\n[9] Behavioral category analysis...")

    category_summary = (
        importance_df
        .groupby("behavior_category")
        .agg(
            feature_count=("feature_id", "count"),
            total_importance=("importance", "sum"),
            average_importance=("importance", "mean"),
            maximum_importance=("importance", "max")
        )
        .sort_values(
            "total_importance",
            ascending=False
        )
    )

    print()

    print(category_summary.to_string())

    # --------------------------------------------------------
    # [10] API behavior analysis
    # --------------------------------------------------------

    print("\n[10] API behavior analysis...")

    api_features = importance_df[
        importance_df["api_name"] != ""
    ].copy()

    print(
        f"API features identified: {len(api_features)}"
    )

    if len(api_features) > 0:

        print("\nTop 20 API behaviors:")

        for _, row in api_features.head(20).iterrows():

            print(
                f"{int(row['rank']):2d}. "
                f"{row['api_name']} "
                f"({row['importance']:.6f})"
            )

    # --------------------------------------------------------
    # [11] Generate summary report
    # --------------------------------------------------------

    print("\n[11] Generating analysis summary...")

    with open(
        SUMMARY_OUTPUT,
        "w",
        encoding="utf-8"
    ) as f:

        f.write("=" * 70 + "\n")
        f.write("MLRan FEATURE BEHAVIOR ANALYSIS\n")
        f.write("=" * 70 + "\n\n")

        f.write("Dataset\n")
        f.write("-" * 70 + "\n")
        f.write("Dataset: MLRan\n")
        f.write("Selected behavioral features: 483\n")
        f.write(
            f"Features analyzed: {len(importance_df)}\n"
        )
        f.write(
            f"Mapped features: {mapped_count}\n"
        )
        f.write(
            f"Unknown features: {unknown_count}\n"
        )
        f.write(
            f"Mapping coverage: {coverage:.2f}%\n\n"
        )

        f.write("Behavioral Category Summary\n")
        f.write("-" * 70 + "\n")

        f.write(
            category_summary.to_string()
        )

        f.write("\n\n")

        f.write("Top 30 Behavioral Features\n")
        f.write("-" * 70 + "\n")

        for _, row in top_30.iterrows():

            f.write(
                f"{int(row['rank']):2d}. "
                f"{row['feature_id']} | "
                f"Importance: {row['importance']:.6f} | "
                f"Category: {row['behavior_category']} | "
                f"Meaning: {row['behavioral_meaning']}\n"
            )

        f.write("\n")

        f.write("Top API Behaviors\n")
        f.write("-" * 70 + "\n")

        for _, row in api_features.head(30).iterrows():

            f.write(
                f"{int(row['rank']):2d}. "
                f"{row['api_name']} | "
                f"Importance: {row['importance']:.6f} | "
                f"Category: {row['behavior_category']}\n"
            )

        f.write("\n")

        f.write("Important Interpretation Note\n")
        f.write("-" * 70 + "\n")
        f.write(
            "The behavioral meaning values are taken directly from "
            "the MLRan feature mapping JSON.\n"
        )
        f.write(
            "Behavior categories are heuristic classifications added "
            "for analysis and visualization.\n"
        )
        f.write(
            "Feature importance values come from the trained "
            "MLRan Random Forest model.\n"
        )
        f.write(
            "Feature importance does not by itself prove that a "
            "behavior is uniquely caused by ransomware.\n"
        )

    print("✓ Summary report saved:")
    print(SUMMARY_OUTPUT)

    # --------------------------------------------------------
    # [12] Final summary
    # --------------------------------------------------------

    print_header("ANALYSIS COMPLETE")

    print(
        f"Features analyzed : {len(importance_df)}"
    )

    print(
        f"Mapped features   : {mapped_count}"
    )

    print(
        f"Mapping coverage  : {coverage:.2f}%"
    )

    print("\nTop 5 features:")

    for _, row in top_30.head(5).iterrows():

        print(
            f"  {int(row['rank'])}. "
            f"{row['feature_id']} → "
            f"{row['behavioral_meaning']} "
            f"({row['importance']:.6f})"
        )

    print("\nFiles created:")

    print(
        f"  {FEATURE_MAPPING_OUTPUT}"
    )

    print(
        f"  {TOP_FEATURES_OUTPUT}"
    )

    print(
        f"  {SUMMARY_OUTPUT}"
    )

    print("\nNext stage:")
    print(
        "Compare MLRan behavioral signals with the "
        "navkrishna21 and RanSMAP approaches."
    )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()