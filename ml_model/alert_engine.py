"""
Layer 5 - Alert & Response Engine
=================================

Consumes the Layer 4 risk/decision output and generates
a structured security alert.

Layer 5 does NOT:
    - retrain the ML model
    - change the Layer 3 threshold
    - modify Layer 4 scoring
    - directly delete files
    - directly terminate processes

It converts the Layer 4 decision into an actionable
security event for the backend/frontend.

Risk mapping:

    LOW
        INFO
        RECORD

    GUARDED
        WARNING
        MONITOR

    HIGH
        ALERT
        CONTAINMENT_RECOMMENDED

    CRITICAL
        CRITICAL
        EMERGENCY_CONTAINMENT_RECOMMENDED
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


# =====================================================================
# PATHS
# =====================================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

DEFAULT_OUTPUT_DIR = (
    PROJECT_ROOT
    / "ml_model"
    / "monitoring"
    / "logs"
    / "alerts"
)

DEFAULT_ALERT_JSONL = (
    DEFAULT_OUTPUT_DIR
    / "alerts.jsonl"
)


# =====================================================================
# ALERT CONFIGURATION
# =====================================================================

RISK_TO_SEVERITY = {
    "LOW": "INFO",
    "GUARDED": "WARNING",
    "HIGH": "ALERT",
    "CRITICAL": "CRITICAL",
}

RISK_TO_ACTION = {
    "LOW": "RECORD",
    "GUARDED": "MONITOR",
    "HIGH": "CONTAINMENT_RECOMMENDED",
    "CRITICAL": "EMERGENCY_CONTAINMENT_RECOMMENDED",
}


# =====================================================================
# HELPERS
# =====================================================================

def _utc_timestamp() -> str:
    return datetime.now(
        timezone.utc
    ).isoformat()


def _safe_float(
    value: Any,
    default: float = 0.0,
) -> float:

    try:
        return float(value)
    except (
        TypeError,
        ValueError,
    ):
        return default


def _safe_copy(
    value: Any,
) -> Any:

    if isinstance(value, dict):

        return {
            str(key): _safe_copy(item)
            for key, item in value.items()
        }

    if isinstance(value, list):

        return [
            _safe_copy(item)
            for item in value
        ]

    if isinstance(value, tuple):

        return [
            _safe_copy(item)
            for item in value
        ]

    if isinstance(value, set):

        return [
            _safe_copy(item)
            for item in value
        ]

    if hasattr(value, "item"):

        try:
            return value.item()
        except Exception:
            pass

    return value


def _generate_alert_id(
    timestamp: str,
    risk_level: str,
    risk_score: float,
) -> str:

    raw = (
        f"{timestamp}|"
        f"{risk_level}|"
        f"{risk_score}|"
        f"{uuid.uuid4()}"
    )

    digest = hashlib.sha256(
        raw.encode("utf-8")
    ).hexdigest()

    return (
        "ALERT-"
        + digest[:16].upper()
    )


# =====================================================================
# ALERT ENGINE
# =====================================================================

class AlertEngine:
    """
    Layer 5 alert generator and persistence layer.
    """

    def __init__(
        self,
        jsonl_path: str | Path = DEFAULT_ALERT_JSONL,
    ) -> None:

        self.jsonl_path = Path(
            jsonl_path
        )

        self.jsonl_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._lock = threading.Lock()

    # ================================================================
    # MESSAGE GENERATION
    # ================================================================

    @staticmethod
    def _build_title(
        risk_level: str,
    ) -> str:

        titles = {
            "LOW":
                "No Immediate Ransomware Risk",

            "GUARDED":
                "Elevated Ransomware Risk Detected",

            "HIGH":
                "High Ransomware Risk Detected",

            "CRITICAL":
                "CRITICAL RANSOMWARE ACTIVITY DETECTED",
        }

        return titles.get(
            risk_level,
            "Security Risk Detected",
        )

    @staticmethod
    def _build_message(
        risk_level: str,
        risk_score: float,
        decision: str,
        reasons: List[str],
    ) -> str:

        if risk_level == "LOW":

            return (
                f"Current telemetry indicates low "
                f"ransomware risk "
                f"(risk score {risk_score:.2f}). "
                f"No immediate containment action is required."
            )

        if risk_level == "GUARDED":

            return (
                f"Elevated behavioral activity detected "
                f"(risk score {risk_score:.2f}). "
                f"Continue monitoring the system for escalation."
            )

        if risk_level == "HIGH":

            return (
                f"High-confidence suspicious activity detected "
                f"(risk score {risk_score:.2f}). "
                f"Containment is recommended."
            )

        if risk_level == "CRITICAL":

            return (
                f"Critical ransomware-like activity detected "
                f"(risk score {risk_score:.2f}). "
                f"Emergency containment is recommended."
            )

        return (
            f"Security risk detected "
            f"(risk score {risk_score:.2f})."
        )

    # ================================================================
    # RECOMMENDED RESPONSE
    # ================================================================

    @staticmethod
    def _recommended_response(
        risk_level: str,
    ) -> Dict[str, Any]:

        if risk_level == "LOW":

            return {
                "mode": "observe",
                "automatic_action": False,
                "recommended_actions": [
                    "Continue monitoring",
                    "Record telemetry",
                ],
            }

        if risk_level == "GUARDED":

            return {
                "mode": "monitor",
                "automatic_action": False,
                "recommended_actions": [
                    "Continue enhanced monitoring",
                    "Review recent file activity",
                    "Watch for additional security indicators",
                ],
            }

        if risk_level == "HIGH":

            return {
                "mode": "containment_recommended",
                "automatic_action": False,
                "recommended_actions": [
                    "Review active processes",
                    "Protect critical files",
                    "Consider isolating the affected host",
                    "Investigate recent file modifications",
                ],
            }

        if risk_level == "CRITICAL":

            return {
                "mode": "emergency_containment_recommended",
                "automatic_action": False,
                "recommended_actions": [
                    "Immediately investigate the host",
                    "Consider network isolation",
                    "Stop confirmed malicious activity",
                    "Protect or restore critical files",
                    "Preserve telemetry for forensic analysis",
                ],
            }

        return {
            "mode": "observe",
            "automatic_action": False,
            "recommended_actions": [
                "Review security telemetry",
            ],
        }

    # ================================================================
    # BUILD ALERT
    # ================================================================

    def build_alert(
        self,
        unified_record: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Convert a Layer 6C unified record into a Layer 5 alert.
        """

        if not isinstance(
            unified_record,
            dict,
        ):

            raise TypeError(
                "unified_record must be a dictionary."
            )

        risk = unified_record.get(
            "risk_decision",
            {},
        )

        prediction = unified_record.get(
            "prediction",
            {},
        )

        if not risk.get(
            "performed",
            False,
        ):

            return {
                "performed": False,
                "status": "risk_decision_unavailable",
                "timestamp": _utc_timestamp(),
            }

        risk_level = str(
            risk.get(
                "risk_level",
                "LOW",
            )
        )

        risk_score = _safe_float(
            risk.get(
                "risk_score",
                0.0,
            )
        )

        decision = risk.get(
            "decision",
            "NO_RANSOMWARE_DECISION",
        )

        reasons = risk.get(
            "reasons",
            [],
        )

        if not isinstance(
            reasons,
            list,
        ):

            reasons = [
                str(reasons)
            ]

        severity = (
            RISK_TO_SEVERITY.get(
                risk_level,
                "INFO",
            )
        )

        action = (
            RISK_TO_ACTION.get(
                risk_level,
                "RECORD",
            )
        )

        timestamp = _utc_timestamp()

        alert_id = _generate_alert_id(
            timestamp,
            risk_level,
            risk_score,
        )

        response = (
            self._recommended_response(
                risk_level
            )
        )

        alert = {

            "performed": True,

            "alert_id":
                alert_id,

            "timestamp":
                timestamp,

            "severity":
                severity,

            "risk_level":
                risk_level,

            "risk_score":
                round(
                    risk_score,
                    2,
                ),

            "decision":
                decision,

            "title":
                self._build_title(
                    risk_level
                ),

            "message":
                self._build_message(
                    risk_level,
                    risk_score,
                    decision,
                    reasons,
                ),

            "recommended_action":
                action,

            "response":
                response,

            "reasons":
                _safe_copy(
                    reasons
                ),

            "prediction":
                {
                    "classification":
                        prediction.get(
                            "classification"
                        ),

                    "ransomware_probability":
                        prediction.get(
                            "ransomware_probability"
                        ),

                    "confidence":
                        prediction.get(
                            "confidence"
                        ),

                    "model":
                        prediction.get(
                            "model"
                        ),

                    "version":
                        prediction.get(
                            "version"
                        ),
                },

            "source":
                "layer5_alert_engine",
        }

        return alert

    # ================================================================
    # PERSISTENCE
    # ================================================================

    def save_alert(
        self,
        alert: Dict[str, Any],
    ) -> None:

        safe_alert = _safe_copy(
            alert
        )

        line = json.dumps(
            safe_alert,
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

    def build_and_save_alert(
        self,
        unified_record: Dict[str, Any],
    ) -> Dict[str, Any]:

        alert = self.build_alert(
            unified_record
        )

        if alert.get(
            "performed",
            False,
        ):

            self.save_alert(
                alert
            )

        return alert

    # ================================================================
    # READ LATEST ALERT
    # ================================================================

    def read_latest_alert(
        self,
    ) -> Dict[str, Any] | None:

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

    def get_paths(
        self,
    ) -> Dict[str, str]:

        return {
            "jsonl": str(
                self.jsonl_path
            )
        }


# =====================================================================
# STANDALONE TEST
# =====================================================================

def _sample_unified_record(
    risk_level: str,
    risk_score: float,
) -> Dict[str, Any]:

    return {

        "timestamp":
            _utc_timestamp(),

        "telemetry_layer":
            "6C",

        "prediction": {

            "performed":
                True,

            "classification":
                (
                    "RANSOMWARE"
                    if risk_level
                    in {
                        "HIGH",
                        "CRITICAL",
                    }
                    else "SAFE"
                ),

            "ransomware_probability":
                (
                    0.95
                    if risk_level
                    == "CRITICAL"
                    else 0.80
                    if risk_level
                    == "HIGH"
                    else 0.40
                ),

            "confidence":
                95.0,

            "model":
                "RandomForestClassifier",

            "version":
                "1.0.0",
        },

        "risk_decision": {

            "performed":
                True,

            "risk_score":
                risk_score,

            "risk_level":
                risk_level,

            "decision":
                (
                    "RANSOMWARE_RISK"
                    if risk_level
                    in {
                        "HIGH",
                        "CRITICAL",
                    }
                    else "NO_RANSOMWARE_DECISION"
                ),

            "reasons": [
                "Controlled Layer 5 integration test"
            ],
        },
    }


def main() -> None:

    print("=" * 80)
    print(
        "LAYER 5 — ALERT ENGINE TEST"
    )
    print("=" * 80)

    test_path = (
        DEFAULT_OUTPUT_DIR
        / "layer5_test_alerts.jsonl"
    )

    if test_path.exists():

        test_path.unlink()

    engine = AlertEngine(
        jsonl_path=test_path
    )

    scenarios = [
        ("LOW", 10.0),
        ("GUARDED", 40.0),
        ("HIGH", 70.0),
        ("CRITICAL", 90.0),
    ]

    for risk_level, score in scenarios:

        print()
        print(
            f"[{risk_level}] Building alert..."
        )

        unified = _sample_unified_record(
            risk_level,
            score,
        )

        alert = (
            engine.build_and_save_alert(
                unified
            )
        )

        print(
            json.dumps(
                alert,
                indent=4,
            )
        )

        if not alert.get(
            "performed",
            False,
        ):

            raise RuntimeError(
                f"Alert was not generated for "
                f"{risk_level}"
            )

        expected_severity = (
            RISK_TO_SEVERITY[
                risk_level
            ]
        )

        if alert.get(
            "severity"
        ) != expected_severity:

            raise RuntimeError(
                f"Incorrect severity for "
                f"{risk_level}: "
                f"{alert.get('severity')}"
            )

        if not alert.get(
            "alert_id"
        ):

            raise RuntimeError(
                "Alert ID missing."
            )

        print(
            f"✓ {risk_level} alert generated."
        )

    latest = (
        engine.read_latest_alert()
    )

    if latest is None:

        raise RuntimeError(
            "Could not read persisted alert."
        )

    print()
    print(
        "✓ Latest alert persisted."
    )

    print(
        f"JSONL: "
        f"{test_path}"
    )

    print()
    print("=" * 80)
    print(
        "LAYER 5 ALERT ENGINE TEST PASSED"
    )
    print("=" * 80)


if __name__ == "__main__":
    main()