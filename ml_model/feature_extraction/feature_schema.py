"""
Layer 2 Feature Schema
======================

Defines the exact feature ordering used by the Layer 2 runtime
behavioral feature extractor.

IMPORTANT
---------
The order defined in FEATURE_NAMES MUST remain unchanged once
the Layer 2 pipeline starts generating production data.

Current feature count: 33

Feature groups
--------------
1. File-system behavioral features : 23
2. Process/system features         : 10

This schema does NOT correspond directly to the 483 MLRan features.
It defines the runtime feature space used by Layer 2.
"""
import math
from typing import Dict, List


# ================================================================
# 1. EXACT FEATURE ORDER
# ================================================================

FEATURE_NAMES: List[str] = [
    # ------------------------------------------------------------
    # FILE-SYSTEM BEHAVIOR
    # ------------------------------------------------------------

    "files_created",
    "files_modified",
    "files_deleted",
    "files_renamed",

    "events_per_second",

    "creations_per_second",
    "modifications_per_second",
    "deletions_per_second",
    "renames_per_second",

    "unique_files_affected",
    "unique_extensions",

    "modification_to_creation_ratio",
    "deletion_to_creation_ratio",
    "rename_to_creation_ratio",

    "destructive_activity_ratio",

    "total_observed_size",
    "average_file_size",
    "maximum_file_size",

    "average_entropy",
    "maximum_entropy",

    "most_common_extension",
    "most_common_extension_count",

    "event_type_count",

    # ------------------------------------------------------------
    # PROCESS / SYSTEM BEHAVIOR
    # ------------------------------------------------------------

    "process_count",
    "accessible_process_count",

    "new_process_count",
    "terminated_process_count",

    "running_process_count",
    "sleeping_process_count",

    "cpu_usage_percent",

    "memory_usage_percent",
    "memory_used_bytes",
    "memory_available_bytes",
]


# ================================================================
# 2. FEATURE DATA TYPES
# ================================================================

FEATURE_TYPES: Dict[str, str] = {

    # File-system features

    "files_created": "int",
    "files_modified": "int",
    "files_deleted": "int",
    "files_renamed": "int",

    "events_per_second": "float",

    "creations_per_second": "float",
    "modifications_per_second": "float",
    "deletions_per_second": "float",
    "renames_per_second": "float",

    "unique_files_affected": "int",
    "unique_extensions": "int",

    "modification_to_creation_ratio": "float",
    "deletion_to_creation_ratio": "float",
    "rename_to_creation_ratio": "float",

    "destructive_activity_ratio": "float",

    "total_observed_size": "int",
    "average_file_size": "float",
    "maximum_file_size": "int",

    "average_entropy": "float",
    "maximum_entropy": "float",

    "most_common_extension": "categorical",
    "most_common_extension_count": "int",

    "event_type_count": "int",

    # Process/system features

    "process_count": "int",
    "accessible_process_count": "int",

    "new_process_count": "int",
    "terminated_process_count": "int",

    "running_process_count": "int",
    "sleeping_process_count": "int",

    "cpu_usage_percent": "float",

    "memory_usage_percent": "float",
    "memory_used_bytes": "int",
    "memory_available_bytes": "int",
}


# ================================================================
# 3. FEATURE GROUPS
# ================================================================

FILE_FEATURE_NAMES: List[str] = [
    "files_created",
    "files_modified",
    "files_deleted",
    "files_renamed",

    "events_per_second",

    "creations_per_second",
    "modifications_per_second",
    "deletions_per_second",
    "renames_per_second",

    "unique_files_affected",
    "unique_extensions",

    "modification_to_creation_ratio",
    "deletion_to_creation_ratio",
    "rename_to_creation_ratio",

    "destructive_activity_ratio",

    "total_observed_size",
    "average_file_size",
    "maximum_file_size",

    "average_entropy",
    "maximum_entropy",

    "most_common_extension",
    "most_common_extension_count",

    "event_type_count",
]


PROCESS_FEATURE_NAMES: List[str] = [
    "process_count",
    "accessible_process_count",

    "new_process_count",
    "terminated_process_count",

    "running_process_count",
    "sleeping_process_count",

    "cpu_usage_percent",

    "memory_usage_percent",
    "memory_used_bytes",
    "memory_available_bytes",
]


# ================================================================
# 4. EXPECTED FEATURE COUNTS
# ================================================================

FILE_FEATURE_COUNT = len(FILE_FEATURE_NAMES)
PROCESS_FEATURE_COUNT = len(PROCESS_FEATURE_NAMES)
FEATURE_COUNT = len(FEATURE_NAMES)


# ================================================================
# 5. VALIDATION
# ================================================================

def validate_schema() -> None:
    """
    Validate the Layer 2 feature schema.

    Raises
    ------
    ValueError
        If the schema is internally inconsistent.
    """

    # Check total count
    if FEATURE_COUNT != 33:
        raise ValueError(
            f"Expected exactly 33 features, "
            f"but found {FEATURE_COUNT}."
        )

    # Check file feature count
    if FILE_FEATURE_COUNT != 23:
        raise ValueError(
            f"Expected 23 file features, "
            f"but found {FILE_FEATURE_COUNT}."
        )

    # Check process feature count
    if PROCESS_FEATURE_COUNT != 10:
        raise ValueError(
            f"Expected 10 process features, "
            f"but found {PROCESS_FEATURE_COUNT}."
        )

    # Check combined ordering
    expected_combined = (
        FILE_FEATURE_NAMES +
        PROCESS_FEATURE_NAMES
    )

    if FEATURE_NAMES != expected_combined:
        raise ValueError(
            "FEATURE_NAMES ordering does not match "
            "FILE_FEATURE_NAMES + PROCESS_FEATURE_NAMES."
        )

    # Check every feature has a declared type
    missing_types = [
        feature
        for feature in FEATURE_NAMES
        if feature not in FEATURE_TYPES
    ]

    if missing_types:
        raise ValueError(
            "Missing data types for features: "
            + ", ".join(missing_types)
        )

    # Check for duplicate feature names
    if len(FEATURE_NAMES) != len(set(FEATURE_NAMES)):
        raise ValueError(
            "Duplicate feature names detected."
        )


# ================================================================
# 6. FEATURE VECTOR VALIDATION
# ================================================================

def validate_feature_vector(
    feature_vector: List
) -> None:
    """
    Validate a Layer 2 feature vector.

    Checks:
    - exactly 33 values
    - numerical features are numeric
    - categorical features are strings
    - numerical values are finite
    """

    if len(feature_vector) != FEATURE_COUNT:
        raise ValueError(
            f"Invalid feature vector length: "
            f"{len(feature_vector)}. "
            f"Expected {FEATURE_COUNT}."
        )

    for index, (feature_name, value) in enumerate(
        zip(FEATURE_NAMES, feature_vector),
        start=1
    ):

        feature_type = FEATURE_TYPES[feature_name]

        # -----------------------------------------------------
        # CATEGORICAL
        # -----------------------------------------------------

        if feature_type == "categorical":

            if not isinstance(value, str):
                raise ValueError(
                    f"Feature {index} "
                    f"({feature_name}) must be a string. "
                    f"Received: {type(value).__name__}"
                )

            continue

        # -----------------------------------------------------
        # NUMERICAL
        # -----------------------------------------------------

        if feature_type in {"int", "float"}:

            if isinstance(value, bool):
                raise ValueError(
                    f"Feature {index} "
                    f"({feature_name}) cannot be boolean."
                )

            if not isinstance(value, (int, float)):
                raise ValueError(
                    f"Feature {index} "
                    f"({feature_name}) must be numeric. "
                    f"Received: {type(value).__name__}"
                )

            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(
                    f"Feature {index} "
                    f"({feature_name}) contains a non-finite value: "
                    f"{value}"
                )

            continue

        raise ValueError(
            f"Unknown feature type '{feature_type}' "
            f"for feature '{feature_name}'."
        )
# ================================================================
# 7. FEATURE DICTIONARY VALIDATION
# ================================================================

def validate_feature_dictionary(
    features: Dict
) -> None:
    """
    Validate a dictionary of extracted Layer 2 features.

    The dictionary must contain exactly the features defined
    in FEATURE_NAMES.
    """

    expected = set(FEATURE_NAMES)
    actual = set(features.keys())

    missing = expected - actual
    extra = actual - expected

    if missing:
        raise ValueError(
            "Missing features: "
            + ", ".join(sorted(missing))
        )

    if extra:
        raise ValueError(
            "Unexpected features: "
            + ", ".join(sorted(extra))
        )


# ================================================================
# 8. CONVERT DICTIONARY → VECTOR
# ================================================================

def features_to_vector(
    features: Dict
) -> List:
    """
    Convert a feature dictionary into the exact Layer 2
    feature-vector ordering.

    IMPORTANT
    ---------
    This function preserves categorical values such as
    most_common_extension.

    Machine-learning encoding of categorical features is
    intentionally handled later by the training/inference
    preprocessing layer.

    Returns
    -------
    list
        Ordered 33-value feature vector.
    """

    validate_feature_dictionary(features)

    vector = [
        features[name]
        for name in FEATURE_NAMES
    ]

    validate_feature_vector(vector)

    return vector


# ================================================================
# 9. CONVERT VECTOR → DICTIONARY
# ================================================================

def vector_to_features(
    feature_vector: List
) -> Dict:
    """
    Convert an ordered Layer 2 feature vector back into
    a feature dictionary.
    """

    validate_feature_vector(feature_vector)

    return dict(
        zip(
            FEATURE_NAMES,
            feature_vector
        )
    )


# ================================================================
# 10. DISPLAY SCHEMA
# ================================================================

def print_schema() -> None:
    """
    Print the complete Layer 2 schema.
    """

    print("=" * 70)
    print("LAYER 2 FEATURE SCHEMA")
    print("=" * 70)

    print()
    print(f"Total features : {FEATURE_COUNT}")
    print(f"File features  : {FILE_FEATURE_COUNT}")
    print(f"Process features: {PROCESS_FEATURE_COUNT}")

    print("\nFEATURE ORDER\n")

    for index, feature in enumerate(
        FEATURE_NAMES,
        start=1
    ):
        feature_type = FEATURE_TYPES[feature]

        print(
            f"{index:2}. "
            f"{feature:35} "
            f"{feature_type}"
        )

    print()
    print("=" * 70)
    print("SCHEMA VALIDATION")
    print("=" * 70)

    try:
        validate_schema()

        print("\n✓ Schema is valid")
        print("✓ Exactly 33 features defined")
        print("✓ 23 file-system features")
        print("✓ 10 process/system features")
        print("✓ No duplicate feature names")
        print("✓ All features have declared types")

    except ValueError as error:
        print("\n✗ Schema validation failed")
        print(f"Error: {error}")

        raise


# ================================================================
# 11. MODULE TEST
# ================================================================

if __name__ == "__main__":

    print_schema()

    print("\nTesting feature-vector conversion...")

    test_features = {
        name: 0
        for name in FEATURE_NAMES
    }

    # most_common_extension is a categorical feature,
    # so the test value must be a string.
    test_features["most_common_extension"] = ".txt"

    vector = features_to_vector(
        test_features
    )

    print(
        f"✓ Dictionary → vector successful"
    )

    print(
        f"Vector length: {len(vector)}"
    )

    restored = vector_to_features(
        vector
    )

    print(
        f"✓ Vector → dictionary successful"
    )

    print(
        f"Dictionary features: {len(restored)}"
    )

    print("\n" + "=" * 70)
    print("FEATURE SCHEMA TEST COMPLETE")
    print("=" * 70)