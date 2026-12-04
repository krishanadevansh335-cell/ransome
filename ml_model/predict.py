"""
Layer 3 - Production Inference
==============================

Production inference interface for the LOCKED Layer 3 model.

The model, preprocessing pipeline, and metadata are loaded ONCE
when this module is imported and then reused for subsequent
predictions.

This is important for real-time/API usage because repeatedly
loading the joblib artifacts for every prediction introduces
unnecessary latency.

LOCKED MODEL
------------
RandomForestClassifier

LOCKED THRESHOLD
----------------
0.69

INPUT
-----
Exactly the canonical 33 Layer-2 features.

OUTPUT
------
Structured prediction dictionary.
"""
from __future__ import annotations

import math
import numpy as np
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Union

import joblib
import pandas as pd

from ml_model.feature_extraction.feature_schema import (
    FEATURE_NAMES,
    FEATURE_TYPES,
    validate_feature_dictionary,
    validate_feature_vector,
)


# =================================================================
# PATHS
# =================================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

MODEL_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "models"
)

PREPROCESSING_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "processed"
    / "layer3_prepared"
)

MODEL_PATH = (
    MODEL_DIR
    / "layer3_model.joblib"
)

METADATA_PATH = (
    MODEL_DIR
    / "layer3_metadata.json"
)

PREPROCESSOR_PATH = (
    PREPROCESSING_DIR
    / "preprocessing_pipeline.joblib"
)


# =================================================================
# LOCKED CONFIGURATION
# =================================================================

DEFAULT_THRESHOLD = 0.69
DEFAULT_MODEL_VERSION = "1.0.0"

RANSOMWARE_LABEL = 1
BENIGN_LABEL = 0


# =================================================================
# TYPES
# =================================================================

FeatureValue = Union[int, float, str]

FeatureDictionary = Dict[
    str,
    FeatureValue,
]


# =================================================================
# ARTIFACT LOADING
# =================================================================

def _load_json(
    path: Path,
) -> Dict[str, Any]:

    if not path.exists():
        raise FileNotFoundError(
            f"Required metadata file does not exist:\n{path}"
        )

    with path.open(
        "r",
        encoding="utf-8",
    ) as file:
        return json.load(file)


def _load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Locked Layer 3 model does not exist:\n{MODEL_PATH}"
        )

    return joblib.load(MODEL_PATH)


def _load_preprocessor():
    if not PREPROCESSOR_PATH.exists():
        raise FileNotFoundError(
            f"Layer 3 preprocessing pipeline does not exist:\n"
            f"{PREPROCESSOR_PATH}"
        )

    return joblib.load(
        PREPROCESSOR_PATH
    )


def _load_metadata() -> Dict[str, Any]:
    return _load_json(
        METADATA_PATH
    )


# =================================================================
# LOAD ARTIFACTS ONCE
# =================================================================
#
# IMPORTANT:
# These are loaded once when this module is first imported.
#
# Flask/backend can then reuse the same in-memory objects for
# subsequent predictions.
#
# =================================================================

MODEL = _load_model()

PREPROCESSOR = _load_preprocessor()

METADATA = _load_metadata()


# =================================================================
# LOCKED THRESHOLD / VERSION
# =================================================================

THRESHOLD = float(
    METADATA
    .get("decision", {})
    .get(
        "threshold",
        DEFAULT_THRESHOLD,
    )
)

MODEL_VERSION = (
    METADATA
    .get(
        "artifact_version",
        DEFAULT_MODEL_VERSION,
    )
)

MODEL_NAME = (
    METADATA
    .get("model", {})
    .get(
        "type",
        type(MODEL).__name__,
    )
)


# =================================================================
# STARTUP VALIDATION
# =================================================================

def _validate_loaded_artifacts() -> None:
    """
    Validate the loaded locked artifacts once at import time.
    """

    if not 0.0 < THRESHOLD < 1.0:
        raise RuntimeError(
            f"Invalid locked threshold: {THRESHOLD}"
        )

    if MODEL_NAME != type(MODEL).__name__:
        raise RuntimeError(
            "Layer 3 model type mismatch.\n"
            f"Metadata: {MODEL_NAME}\n"
            f"Loaded: {type(MODEL).__name__}"
        )

    feature_count = (
        METADATA
        .get("runtime_input", {})
        .get("feature_count")
    )

    if feature_count != len(FEATURE_NAMES):
        raise RuntimeError(
            "Layer 3 runtime feature count mismatch.\n"
            f"Metadata: {feature_count}\n"
            f"Schema: {len(FEATURE_NAMES)}"
        )

    if not hasattr(
        MODEL,
        "predict_proba",
    ):
        raise RuntimeError(
            "Locked Layer 3 model does not support "
            "predict_proba()."
        )


_validate_loaded_artifacts()


# =================================================================
# FEATURE VALIDATION
# =================================================================

def _validate_feature_types(
    features: FeatureDictionary,
) -> None:

    for feature_name in FEATURE_NAMES:

        value = features[
            feature_name
        ]

        feature_type = FEATURE_TYPES[
            feature_name
        ]

        if feature_type == "categorical":

            if not isinstance(
                value,
                str,
            ):
                raise TypeError(
                    f"Feature '{feature_name}' "
                    f"must be a string. "
                    f"Received: "
                    f"{type(value).__name__}"
                )

            continue

        if feature_type in {
            "int",
            "float",
        }:

            if isinstance(
                value,
                bool,
            ):
                raise TypeError(
                    f"Feature '{feature_name}' "
                    "cannot be boolean."
                )

            if not isinstance(
                value,
                (
                    int,
                    float,
                    np.integer,
                    np.floating,
                ),
            ):
                raise TypeError(
                    f"Feature '{feature_name}' "
                    f"must be numeric. "
                    f"Received: "
                    f"{type(value).__name__}"
                )
            numeric_value = float(value)

            if not math.isfinite(numeric_value):
                raise ValueError(
                    f"Feature '{feature_name}' "
                    f"contains a non-finite value: "
                    f"{value}"
                )
            continue

        raise ValueError(
            f"Unknown feature type: "
            f"{feature_type}"
        )


def _features_to_dataframe(
    features: FeatureDictionary,
) -> pd.DataFrame:

    ordered_values = [
        features[name]
        for name in FEATURE_NAMES
    ]
    dataframe = pd.DataFrame(
        [ordered_values],
        columns=FEATURE_NAMES,
    )
    for feature_name in FEATURE_NAMES:

        if feature_name == "most_common_extension":
            dataframe[feature_name] = (
                dataframe[feature_name]
                .astype(str)
            )
        else:
            dataframe[feature_name] = pd.to_numeric(
                dataframe[feature_name],
                errors="raise",
            )

    return dataframe


# =================================================================
# RISK SCORE
# =================================================================

def _calculate_risk_score(
    probability: float,
) -> int:

    score = round(
        probability * 100
    )

    return max(
        0,
        min(
            100,
            score,
        ),
    )


# =================================================================
# PUBLIC PREDICTION API
# =================================================================

def predict(
    features: FeatureDictionary,
) -> Dict[str, Any]:
    """
    Perform inference using the already-loaded Layer 3 artifacts.
    """

    start_time = time.perf_counter()

    # -------------------------------------------------------------
    # Validate dictionary
    # -------------------------------------------------------------

    if not isinstance(
        features,
        dict,
    ):
        raise TypeError(
            "features must be a dictionary."
        )

    validate_feature_dictionary(
        features
    )

    _validate_feature_types(
        features
    )

    # -------------------------------------------------------------
    # Build ordered 33-feature vector
    # -------------------------------------------------------------

    vector = []

    for feature_name in FEATURE_NAMES:

        value = features[feature_name]

        # Normalize NumPy scalar types into native Python types
        # before passing them to the canonical schema validator.
        if isinstance(value, np.integer):
            value = int(value)

        elif isinstance(value, np.floating):
            value = float(value)

        elif isinstance(value, np.bool_):
            value = bool(value)

        vector.append(value)

    validate_feature_vector(
        vector
    )

    # -------------------------------------------------------------
    # Raw -> preprocessing
    # -------------------------------------------------------------

    dataframe = _features_to_dataframe(
        features
    )

    processed = PREPROCESSOR.transform(
        dataframe
    )

    # -------------------------------------------------------------
    # Restore feature names after preprocessing
    #
    # This removes the sklearn warning that occurred previously.
    # -------------------------------------------------------------

    try:

        processed_feature_names = (
            PREPROCESSOR
            .get_feature_names_out()
        )

        processed = pd.DataFrame(
            processed,
            columns=processed_feature_names,
        )

    except AttributeError:

        # Fallback if the installed sklearn version does not
        # expose get_feature_names_out().
        pass

    # -------------------------------------------------------------
    # Prediction probability
    # -------------------------------------------------------------

    probabilities = (
        MODEL.predict_proba(
            processed
        )
    )

    if (
        probabilities.ndim != 2
        or probabilities.shape[1] != 2
    ):
        raise RuntimeError(
            "Unexpected predict_proba() output shape: "
            f"{probabilities.shape}"
        )

    benign_probability = float(
        probabilities[0][
            BENIGN_LABEL
        ]
    )

    ransomware_probability = float(
        probabilities[0][
            RANSOMWARE_LABEL
        ]
    )

    # -------------------------------------------------------------
    # Probability validation
    # -------------------------------------------------------------

    if not (
        0.0
        <= ransomware_probability
        <= 1.0
    ):
        raise RuntimeError(
            "Invalid ransomware probability: "
            f"{ransomware_probability}"
        )

    # -------------------------------------------------------------
    # Classification
    # -------------------------------------------------------------

    if ransomware_probability >= THRESHOLD:

        classification = "RANSOMWARE"

        confidence = (
            ransomware_probability * 100.0
        )

    else:

        classification = "SAFE"

        confidence = (
            benign_probability * 100.0
        )

    # -------------------------------------------------------------
    # Risk
    # -------------------------------------------------------------

    risk_score = _calculate_risk_score(
        ransomware_probability
    )

    # -------------------------------------------------------------
    # Timing
    # -------------------------------------------------------------

    inference_ms = (
        time.perf_counter()
        - start_time
    ) * 1000.0

    # -------------------------------------------------------------
    # Result
    # -------------------------------------------------------------

    return {

        "performed": True,

        "classification":
            classification,

        "probability":
            round(
                ransomware_probability,
                6,
            ),

        "confidence":
            round(
                confidence,
                2,
            ),

        "risk_score":
            risk_score,

        "model":
            MODEL_NAME,

        "version":
            MODEL_VERSION,

        "threshold":
            THRESHOLD,

        "benign_probability":
            round(
                benign_probability,
                6,
            ),

        "ransomware_probability":
            round(
                ransomware_probability,
                6,
            ),

        "inference_ms":
            round(
                inference_ms,
                4,
            ),
    }


# =================================================================
# VECTOR API
# =================================================================

def predict_from_vector(
    vector: List[Any],
) -> Dict[str, Any]:

    validate_feature_vector(
        vector
    )

    features = dict(
        zip(
            FEATURE_NAMES,
            vector,
        )
    )

    return predict(
        features
    )


# =================================================================
# MODEL INFORMATION
# =================================================================

def get_model_info() -> Dict[str, Any]:

    return {

        "model":
            MODEL_NAME,

        "version":
            MODEL_VERSION,

        "status":
            METADATA.get(
                "status",
                "UNKNOWN",
            ),

        "threshold":
            THRESHOLD,

        "feature_count":
            len(FEATURE_NAMES),

        "positive_class":
            METADATA
            .get("decision", {})
            .get(
                "positive_class_name",
                "RANSOMWARE_LIKE",
            ),

        "negative_class":
            METADATA
            .get("decision", {})
            .get(
                "negative_class_name",
                "BENIGN",
            ),

        "artifacts_loaded_at_startup":
            True,
    }


# =================================================================
# SMOKE TEST
# =================================================================

def _create_test_features() -> FeatureDictionary:

    features: FeatureDictionary = {}

    for feature_name in FEATURE_NAMES:

        feature_type = FEATURE_TYPES[
            feature_name
        ]

        if feature_type == "categorical":

            features[
                feature_name
            ] = ".txt"

        elif feature_type == "float":

            features[
                feature_name
            ] = 0.0

        elif feature_type == "int":

            features[
                feature_name
            ] = 0

        else:

            raise RuntimeError(
                f"Unsupported feature type: "
                f"{feature_type}"
            )

    return features


def main() -> None:

    print("=" * 70)
    print(
        "LAYER 3 — OPTIMIZED PREDICTION TEST"
    )
    print("=" * 70)

    print()
    print(
        "[1] Locked model information"
    )

    info = get_model_info()

    for key, value in info.items():

        print(
            f"{key:30}: {value}"
        )

    # -------------------------------------------------------------
    # Warm-up prediction
    # -------------------------------------------------------------

    print()
    print(
        "[2] Running warm-up prediction..."
    )

    test_features = (
        _create_test_features()
    )

    warmup = predict(
        test_features
    )

    print(
        "✓ Warm-up complete."
    )

    print(
        json.dumps(
            warmup,
            indent=4,
        )
    )

    # -------------------------------------------------------------
    # Repeated inference benchmark
    # -------------------------------------------------------------

    print()
    print(
        "[3] Measuring repeated inference latency..."
    )

    inference_times = []

    for _ in range(10):

        result = predict(
            test_features
        )

        inference_times.append(
            result["inference_ms"]
        )

    average_ms = (
        sum(inference_times)
        / len(inference_times)
    )

    minimum_ms = min(
        inference_times
    )

    maximum_ms = max(
        inference_times
    )

    print(
        f"Runs       : 10"
    )

    print(
        f"Average ms : "
        f"{average_ms:.4f}"
    )

    print(
        f"Minimum ms : "
        f"{minimum_ms:.4f}"
    )

    print(
        f"Maximum ms : "
        f"{maximum_ms:.4f}"
    )

    # -------------------------------------------------------------
    # Validation
    # -------------------------------------------------------------

    print()
    print(
        "[4] Validation"
    )

    if warmup["performed"]:

        print(
            "✓ Prediction performed."
        )

    else:

        raise RuntimeError(
            "Prediction was not performed."
        )

    if warmup["threshold"] != THRESHOLD:

        raise RuntimeError(
            "Threshold mismatch."
        )

    print(
        "✓ Locked threshold is correct."
    )

    if warmup["version"] != MODEL_VERSION:

        raise RuntimeError(
            "Model version mismatch."
        )

    print(
        "✓ Model version is correct."
    )

    if warmup["inference_ms"] <= 0:

        raise RuntimeError(
            "Invalid inference timing."
        )

    print(
        "✓ Inference timing recorded."
    )

    print()
    print("=" * 70)
    print(
        "OPTIMIZED LAYER 3 PREDICTION TEST PASSED"
    )
    print("=" * 70)


if __name__ == "__main__":
    main()