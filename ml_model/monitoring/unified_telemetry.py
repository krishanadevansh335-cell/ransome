"""
Layer 6C - Unified Telemetry
============================

Coordinates and persists:

    Layer 2
        33-feature behavioral telemetry

    Layer 6A
        process/system/VSS telemetry

    Layer 6B
        honeypot/decoy telemetry

    Layer 3
        locked ML prediction

    Layer 4
        risk/decision engine

    Layer 5
        alert/response engine

Architecture:

    Layer 2
       |
       v
    Layer 6C
       |
       +---- Layer 6A
       |
       +---- Layer 6B
       |
       v
    Layer 3
       |
       v
    Layer 4
       |
       v
    Layer 5
       |
       v
    Unified JSONL

IMPORTANT
---------
Layer 3 remains the locked ML model.

Layer 4 remains the final risk/decision engine.

Layer 5 converts the Layer 4 decision into an
actionable alert.

Layer 6C coordinates and persists all results.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from ml_model.feature_extraction.feature_schema import (
    FEATURE_COUNT,
    FEATURE_NAMES,
    validate_feature_dictionary,
    validate_feature_vector,
)

from ml_model.predict import predict

from ml_model.risk_engine import evaluate_risk

from ml_model.alert_engine import AlertEngine


# =====================================================================
# PATHS
# =====================================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent.parent
)

DEFAULT_OUTPUT_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "monitoring"
    / "logs"
    / "unified_telemetry"
)

DEFAULT_JSONL_PATH = (
    DEFAULT_OUTPUT_DIR
    / "unified_telemetry.jsonl"
)

DEFAULT_ALERT_JSONL_PATH = (
    PROJECT_ROOT
    / "ml_model"
    / "monitoring"
    / "logs"
    / "alerts"
    / "alerts.jsonl"
)


# =====================================================================
# UNIFIED TELEMETRY
# =====================================================================

class UnifiedTelemetry:
    """
    Coordinates Layer 2, Layer 6A, Layer 6B,
    Layer 3, Layer 4, and Layer 5.
    """

    def __init__(
        self,
        jsonl_path: str | Path = DEFAULT_JSONL_PATH,
        auto_prediction: bool = True,
        auto_risk_decision: bool = True,
        auto_alert: bool = True,
        alert_jsonl_path: str | Path = DEFAULT_ALERT_JSONL_PATH,
    ) -> None:

        self.jsonl_path = Path(
            jsonl_path
        )

        self.jsonl_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.auto_prediction = bool(
            auto_prediction
        )

        self.auto_risk_decision = bool(
            auto_risk_decision
        )

        self.auto_alert = bool(
            auto_alert
        )

        self.alert_engine = AlertEngine(
            jsonl_path=alert_jsonl_path
        )

        self._lock = threading.Lock()

        self.last_record: Optional[
            Dict[str, Any]
        ] = None

    # =================================================================
    # JSON SAFETY
    # =================================================================

    @staticmethod
    def _safe_copy(
        value: Any,
    ) -> Any:

        if isinstance(
            value,
            dict,
        ):

            return {
                str(key):
                    UnifiedTelemetry._safe_copy(
                        item
                    )
                for key, item in value.items()
            }

        if isinstance(
            value,
            list,
        ):

            return [
                UnifiedTelemetry._safe_copy(
                    item
                )
                for item in value
            ]

        if isinstance(
            value,
            tuple,
        ):

            return [
                UnifiedTelemetry._safe_copy(
                    item
                )
                for item in value
            ]

        if isinstance(
            value,
            set,
        ):

            return [
                UnifiedTelemetry._safe_copy(
                    item
                )
                for item in value
            ]

        if hasattr(
            value,
            "item",
        ):

            try:
                return value.item()
            except Exception:
                pass

        return value

    @staticmethod
    def _utc_timestamp() -> str:

        return datetime.now(
            timezone.utc
        ).isoformat()

    # =================================================================
    # LAYER 2 NORMALIZATION
    # =================================================================

    def _normalize_layer2(
        self,
        layer2: Dict[str, Any],
    ) -> Dict[str, Any]:

        if not isinstance(
            layer2,
            dict,
        ):

            raise TypeError(
                "Layer 2 telemetry must be a dictionary."
            )

        # -------------------------------------------------------------
        # Standard BehavioralWindow result
        # -------------------------------------------------------------

        if "features" in layer2:

            features = layer2.get(
                "features"
            )

            if not isinstance(
                features,
                dict,
            ):

                raise TypeError(
                    "layer2['features'] must be a dictionary."
                )

            validate_feature_dictionary(
                features
            )

            vector = layer2.get(
                "vector"
            )

            if vector is None:

                vector = [
                    features[name]
                    for name in FEATURE_NAMES
                ]

            validate_feature_vector(
                vector
            )

        # -------------------------------------------------------------
        # Direct feature dictionary
        # -------------------------------------------------------------

        else:

            features = {
                name: layer2[name]
                for name in FEATURE_NAMES
                if name in layer2
            }

            validate_feature_dictionary(
                features
            )

            vector = [
                features[name]
                for name in FEATURE_NAMES
            ]

            validate_feature_vector(
                vector
            )

        normalized = {

            "feature_count":
                FEATURE_COUNT,

            "feature_names":
                list(FEATURE_NAMES),

            "vector":
                self._safe_copy(
                    vector
                ),

            "features":
                self._safe_copy(
                    features
                ),
        }

        # -------------------------------------------------------------
        # Preserve Layer-2 metadata
        # -------------------------------------------------------------

        metadata_keys = [
            "window_start",
            "window_end",
            "elapsed_seconds",
            "window_duration",
            "duration_seconds",
            "events_observed",
            "event_count",
            "saved",
            "storage",
        ]

        for key in metadata_keys:

            if key in layer2:

                normalized[key] = (
                    self._safe_copy(
                        layer2[key]
                    )
                )

        return normalized

    # =================================================================
    # LAYER 3
    # =================================================================

    def _run_layer3_prediction(
        self,
        layer2: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Run the locked Layer 3 model.
        """

        try:

            prediction = predict(
                layer2["features"]
            )

            result = dict(
                prediction
            )

            result[
                "source"
            ] = "layer6c_layer3"

            result[
                "feature_count"
            ] = FEATURE_COUNT

            return result

        except Exception as error:

            return {

                "performed":
                    False,

                "status":
                    "layer3_error",

                "source":
                    "layer6c_layer3",

                "feature_count":
                    FEATURE_COUNT,

                "error":
                    str(error),
            }

    # =================================================================
    # LAYER 4
    # =================================================================

    def _run_layer4_risk_decision(
        self,
        layer2: Dict[str, Any],
        prediction: Dict[str, Any],
        layer6a: Dict[str, Any],
        layer6b: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Run Layer 4.
        """

        if not prediction.get(
            "performed",
            False,
        ):

            return {

                "performed":
                    False,

                "status":
                    "layer4_skipped",

                "reason":
                    "Layer 3 prediction was not performed.",
            }

        try:

            result = evaluate_risk(

                layer2=
                    layer2,

                prediction=
                    prediction,

                layer6a=
                    layer6a,

                layer6b=
                    layer6b,
            )

            result = dict(
                result
            )

            result[
                "source"
            ] = "layer6c_layer4"

            return result

        except Exception as error:

            return {

                "performed":
                    False,

                "status":
                    "layer4_error",

                "source":
                    "layer6c_layer4",

                "error":
                    str(error),
            }

    # =================================================================
    # LAYER 5
    # =================================================================

    def _run_layer5_alert(
        self,
        unified_record: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Convert the Layer 4 decision into a Layer 5 alert.
        """

        try:

            alert = (
                self.alert_engine
                .build_and_save_alert(
                    unified_record
                )
            )

            return dict(
                alert
            )

        except Exception as error:

            return {

                "performed":
                    False,

                "status":
                    "layer5_error",

                "source":
                    "layer6c_layer5",

                "error":
                    str(error),
            }

    # =================================================================
    # BUILD RECORD
    # =================================================================

    def build_record(
        self,
        layer2: Optional[
            Dict[str, Any]
        ] = None,

        layer6a: Optional[
            Dict[str, Any]
        ] = None,

        layer6b: Optional[
            Dict[str, Any]
        ] = None,

        extra: Optional[
            Dict[str, Any]
        ] = None,

        # Backward-compatible aliases
        layer2_result: Optional[
            Dict[str, Any]
        ] = None,

        system_activity: Optional[
            Dict[str, Any]
        ] = None,

        honeypot_activity: Optional[
            Dict[str, Any]
        ] = None,

        window_duration: Optional[
            float
        ] = None,
    ) -> Dict[str, Any]:
        """
        Build a complete Layer-6C record.

        Includes:

            Layer 2
            Layer 6A
            Layer 6B
            Layer 3
            Layer 4
            Layer 5
        """

        # -------------------------------------------------------------
        # Resolve aliases
        # -------------------------------------------------------------

        if layer2 is None:

            layer2 = layer2_result

        if layer6a is None:

            layer6a = (
                system_activity
                or {}
            )

        if layer6b is None:

            layer6b = (
                honeypot_activity
                or {}
            )

        if layer2 is None:

            raise ValueError(
                "Layer 2 telemetry is required."
            )

        layer6a = dict(
            layer6a or {}
        )

        layer6b = dict(
            layer6b or {}
        )

        # -------------------------------------------------------------
        # Normalize Layer 2
        # -------------------------------------------------------------

        normalized_layer2 = (
            self._normalize_layer2(
                layer2
            )
        )

        if (
            window_duration is not None
            and "window_duration"
            not in normalized_layer2
        ):

            normalized_layer2[
                "window_duration"
            ] = float(
                window_duration
            )

        # -------------------------------------------------------------
        # Layer 3
        # -------------------------------------------------------------

        if self.auto_prediction:

            prediction = (
                self._run_layer3_prediction(
                    normalized_layer2
                )
            )

        else:

            prediction = {

                "performed":
                    False,

                "status":
                    "prediction_disabled",

                "source":
                    "layer6c_layer3",

                "feature_count":
                    FEATURE_COUNT,
            }

        # -------------------------------------------------------------
        # Layer 4
        # -------------------------------------------------------------

        if self.auto_risk_decision:

            risk_decision = (
                self._run_layer4_risk_decision(

                    layer2=
                        normalized_layer2,

                    prediction=
                        prediction,

                    layer6a=
                        layer6a,

                    layer6b=
                        layer6b,
                )
            )

        else:

            risk_decision = {

                "performed":
                    False,

                "status":
                    "risk_decision_disabled",

                "source":
                    "layer6c_layer4",
            }

        # -------------------------------------------------------------
        # Build preliminary unified record
        #
        # Layer 5 consumes this complete Layer 6C record.
        # -------------------------------------------------------------

        record = {

            "timestamp":
                self._utc_timestamp(),

            "telemetry_layer":
                "6C",

            "layer2":
                self._safe_copy(
                    normalized_layer2
                ),

            "layer6a":
                self._safe_copy(
                    layer6a
                ),

            "layer6b":
                self._safe_copy(
                    layer6b
                ),

            "prediction":
                self._safe_copy(
                    prediction
                ),

            "risk_decision":
                self._safe_copy(
                    risk_decision
                ),
        }

        # -------------------------------------------------------------
        # Layer 5
        # -------------------------------------------------------------

        if (
            self.auto_alert
            and risk_decision.get(
                "performed",
                False,
            )
        ):

            alert = (
                self._run_layer5_alert(
                    record
                )
            )

        else:

            alert = {

                "performed":
                    False,

                "status":
                    (
                        "alert_disabled"
                        if not self.auto_alert
                        else "risk_decision_unavailable"
                    ),

                "source":
                    "layer6c_layer5",
            }

        record[
            "alert"
        ] = self._safe_copy(
            alert
        )

        # -------------------------------------------------------------
        # Optional extra telemetry
        # -------------------------------------------------------------

        if extra:

            record[
                "extra"
            ] = self._safe_copy(
                extra
            )

        return record

    # =================================================================
    # PERSISTENCE
    # =================================================================

    def save_record(
        self,
        record: Dict[str, Any],
    ) -> None:

        if not isinstance(
            record,
            dict,
        ):

            raise TypeError(
                "record must be a dictionary."
            )

        safe_record = (
            self._safe_copy(
                record
            )
        )

        line = json.dumps(
            safe_record,
            ensure_ascii=False,
        )

        with self._lock:

            with self.jsonl_path.open(
                "a",
                encoding="utf-8",
            ) as file:

                file.write(
                    line
                    + "\n"
                )

        self.last_record = (
            safe_record
        )

    def build_and_save_record(
        self,
        *args,
        **kwargs,
    ) -> Dict[str, Any]:

        record = self.build_record(
            *args,
            **kwargs,
        )

        self.save_record(
            record
        )

        return record

    # =================================================================
    # READ LATEST
    # =================================================================

    def read_latest_record(
        self,
    ) -> Optional[
        Dict[str, Any]
    ]:

        if not self.jsonl_path.exists():

            return None

        latest = None

        with self.jsonl_path.open(
            "r",
            encoding="utf-8",
        ) as file:

            for line in file:

                line = line.strip()

                if not line:
                    continue

                try:

                    latest = json.loads(
                        line
                    )

                except json.JSONDecodeError:

                    continue

        return latest

    # =================================================================
    # PATHS
    # =================================================================

    def get_paths(
        self,
    ) -> Dict[str, str]:

        return {

            "jsonl":
                str(
                    self.jsonl_path
                ),

            "alerts_jsonl":
                self.alert_engine
                .get_paths()["jsonl"],
        }


# =====================================================================
# MODULE TEST
# =====================================================================

def _build_test_layer2() -> Dict[str, Any]:

    from ml_model.feature_extraction.feature_schema import (
        FEATURE_TYPES,
    )

    features: Dict[
        str,
        Any,
    ] = {}

    for feature_name in FEATURE_NAMES:

        feature_type = (
            FEATURE_TYPES[
                feature_name
            ]
        )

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

    return {

        "features":
            features,

        "vector":
            [
                features[name]
                for name in FEATURE_NAMES
            ],

        "feature_count":
            FEATURE_COUNT,

        "events_observed":
            0,

        "window_duration":
            30.0,
    }


def main() -> None:

    print("=" * 80)
    print(
        "LAYER 6C — LAYER 3 → LAYER 4 → LAYER 5 TEST"
    )
    print("=" * 80)

    test_root = (
        PROJECT_ROOT
        / "ml_model"
        / "monitoring"
        / "layer5_integration_test"
    )

    test_root.mkdir(
        parents=True,
        exist_ok=True,
    )

    unified_path = (
        test_root
        / "unified.jsonl"
    )

    alerts_path = (
        test_root
        / "alerts.jsonl"
    )

    if unified_path.exists():
        unified_path.unlink()

    if alerts_path.exists():
        alerts_path.unlink()

    telemetry = UnifiedTelemetry(

        jsonl_path=
            unified_path,

        auto_prediction=
            True,

        auto_risk_decision=
            True,

        auto_alert=
            True,

        alert_jsonl_path=
            alerts_path,
    )

    print()
    print(
        "[1] Building test Layer-2 vector..."
    )

    layer2 = (
        _build_test_layer2()
    )

    print(
        "✓ 33-feature Layer-2 vector created."
    )

    print()
    print(
        "[2] Building complete unified record..."
    )

    record = (
        telemetry.build_and_save_record(

            layer2=
                layer2,

            layer6a={
                "vssadmin_detected":
                    False,

                "vss_activity_detected":
                    False,

                "suspicious_process_activity":
                    False,

                "system_activity_detected":
                    False,
            },

            layer6b={
                "suspicious_activity":
                    False,

                "honeypot_activity_detected":
                    False,

                "events_observed":
                    0,
            },
        )
    )

    print(
        "✓ Unified record created."
    )

    # -------------------------------------------------------------
    # Layer 3
    # -------------------------------------------------------------

    prediction = record[
        "prediction"
    ]

    if not prediction.get(
        "performed",
        False,
    ):

        raise RuntimeError(
            "Layer 3 prediction failed."
        )

    print(
        "✓ Layer 3 prediction performed."
    )

    # -------------------------------------------------------------
    # Layer 4
    # -------------------------------------------------------------

    risk = record[
        "risk_decision"
    ]

    if not risk.get(
        "performed",
        False,
    ):

        raise RuntimeError(
            "Layer 4 risk decision failed."
        )

    print(
        "✓ Layer 4 risk decision performed."
    )

    # -------------------------------------------------------------
    # Layer 5
    # -------------------------------------------------------------

    alert = record[
        "alert"
    ]

    if not alert.get(
        "performed",
        False,
    ):

        raise RuntimeError(
            "Layer 5 alert generation failed."
        )

    print(
        "✓ Layer 5 alert generated."
    )

    if not alert.get(
        "alert_id"
    ):

        raise RuntimeError(
            "Layer 5 alert ID missing."
        )

    print(
        f"✓ Alert ID: "
        f"{alert['alert_id']}"
    )

    if alert.get(
        "severity"
    ) not in {
        "INFO",
        "WARNING",
        "ALERT",
        "CRITICAL",
    }:

        raise RuntimeError(
            "Invalid Layer 5 severity."
        )

    print(
        f"✓ Alert severity: "
        f"{alert['severity']}"
    )

    if alert.get(
        "risk_level"
    ) not in {
        "LOW",
        "GUARDED",
        "HIGH",
        "CRITICAL",
    }:

        raise RuntimeError(
            "Invalid Layer 5 risk level."
        )

    print(
        f"✓ Alert risk level: "
        f"{alert['risk_level']}"
    )

    # -------------------------------------------------------------
    # Persistence
    # -------------------------------------------------------------

    print()
    print(
        "[3] Validating persistence..."
    )

    latest = (
        telemetry.read_latest_record()
    )

    if latest is None:

        raise RuntimeError(
            "Unified record was not persisted."
        )

    print(
        "✓ Unified record persisted."
    )

    if not latest.get(
        "prediction",
        {},
    ).get(
        "performed",
        False,
    ):

        raise RuntimeError(
            "Persisted Layer 3 prediction missing."
        )

    print(
        "✓ Persisted Layer 3 prediction."
    )

    if not latest.get(
        "risk_decision",
        {},
    ).get(
        "performed",
        False,
    ):

        raise RuntimeError(
            "Persisted Layer 4 decision missing."
        )

    print(
        "✓ Persisted Layer 4 decision."
    )

    if not latest.get(
        "alert",
        {},
    ).get(
        "performed",
        False,
    ):

        raise RuntimeError(
            "Persisted Layer 5 alert missing."
        )

    print(
        "✓ Persisted Layer 5 alert."
    )

    latest_alert = (
        telemetry
        .alert_engine
        .read_latest_alert()
    )

    if latest_alert is None:

        raise RuntimeError(
            "Alert JSONL persistence failed."
        )

    print(
        "✓ Alert JSONL persistence verified."
    )

    print()
    print(
        "UNIFIED RECORD"
    )

    print(
        json.dumps(
            record,
            indent=4,
            default=str,
        )
    )

    print()
    print(
        "PATHS"
    )

    print(
        f"Unified JSONL: "
        f"{unified_path}"
    )

    print(
        f"Alert JSONL  : "
        f"{alerts_path}"
    )

    print()
    print("=" * 80)
    print(
        "LAYER 6C → LAYER 3 → LAYER 4 → LAYER 5 "
        "INTEGRATION PASSED"
    )
    print("=" * 80)


if __name__ == "__main__":
    main()