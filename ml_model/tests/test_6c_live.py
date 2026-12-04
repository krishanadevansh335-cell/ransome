"""
Layer 6C Live Integration Test
==============================

Validates:

    REAL filesystem activity
            ↓
        Watchdog
            ↓
    Layer 2 BehavioralWindow
            ↓
      33 Layer-2 features
            ↓
    Layer 6C UnifiedTelemetry
            ↓
      Layer 3 Random Forest
            ↓
      Layer 4 Risk Engine
            ↓
      Layer 5 Alert Engine
            ↓
     persisted JSONL

No model training occurs.
No threshold changes occur.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from ml_model.feature_extraction.feature_schema import (
    FEATURE_COUNT,
    FEATURE_NAMES,
)

from ml_model.monitoring.behavioral_window import (
    BehavioralWindow,
)

from ml_model.monitoring.unified_telemetry import (
    UnifiedTelemetry,
)


# =====================================================================
# CONFIGURATION
# =====================================================================

TEST_DURATION = 8.0

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent.parent
)

TEST_ROOT = (
    PROJECT_ROOT
    / "ml_model"
    / "monitoring"
    / "test_6c_live"
)

WATCHDOG_DIR = (
    TEST_ROOT
    / "watchdog"
)

JSONL_PATH = (
    TEST_ROOT
    / "unified_telemetry.jsonl"
)

ALERT_JSONL_PATH = (
    TEST_ROOT
    / "alerts.jsonl"
)


# =====================================================================
# HELPERS
# =====================================================================

def require(
    condition: bool,
    message: str,
) -> None:

    if not condition:

        raise RuntimeError(
            message
        )


def print_json(
    title: str,
    value: Any,
) -> None:

    print()
    print(title)

    print(
        json.dumps(
            value,
            indent=4,
            default=str,
        )
    )


# =====================================================================
# WATCHDOG BRIDGE
# =====================================================================

class LiveWatchdogHandler(
    FileSystemEventHandler
):

    def __init__(
        self,
        behavioral_window: BehavioralWindow,
    ) -> None:

        super().__init__()

        self.behavioral_window = (
            behavioral_window
        )

        self.event_count = 0

    def _dispatch(
        self,
        event_type: str,
        file_path: str,
    ) -> None:

        if not (
            self.behavioral_window.is_active
        ):

            return

        try:

            self.behavioral_window.add_event(

                event_type=
                    event_type,

                file_path=
                    str(file_path),

                timestamp=
                    time.time(),
            )

            self.event_count += 1

            print(
                f"WATCHDOG → "
                f"{event_type:<8} "
                f"{file_path}"
            )

        except RuntimeError:

            pass

    def on_created(
        self,
        event,
    ) -> None:

        if not event.is_directory:

            self._dispatch(
                "CREATED",
                event.src_path,
            )

    def on_modified(
        self,
        event,
    ) -> None:

        if not event.is_directory:

            self._dispatch(
                "MODIFIED",
                event.src_path,
            )

    def on_deleted(
        self,
        event,
    ) -> None:

        if not event.is_directory:

            self._dispatch(
                "DELETED",
                event.src_path,
            )

    def on_moved(
        self,
        event,
    ) -> None:

        if not event.is_directory:

            self._dispatch(
                "MOVED",
                event.dest_path,
            )


# =====================================================================
# CONTROLLED LIVE WORKLOAD
# =====================================================================

def generate_test_activity(
    directory: Path,
) -> None:

    print(
        "\n[5] Generating REAL filesystem activity..."
    )

    files = []

    # ---------------------------------------------------------------
    # CREATE
    # ---------------------------------------------------------------

    for index in range(12):

        path = (
            directory
            / f"live_6c_{index}.txt"
        )

        path.write_text(
            (
                "Layer 6C live integration test.\n"
            ),
            encoding="utf-8",
        )

        files.append(
            path
        )

        time.sleep(
            0.06
        )

    # ---------------------------------------------------------------
    # MODIFY
    # ---------------------------------------------------------------

    for path in files:

        with path.open(
            "a",
            encoding="utf-8",
        ) as file:

            file.write(
                "Modification event.\n"
            )

        time.sleep(
            0.04
        )

    # ---------------------------------------------------------------
    # RENAME
    # ---------------------------------------------------------------

    for index, path in enumerate(
        files[:4]
    ):

        target = (
            directory
            / f"renamed_6c_{index}.txt"
        )

        try:

            path.rename(
                target
            )

            files[index] = target

        except OSError:

            pass

    # ---------------------------------------------------------------
    # DELETE
    # ---------------------------------------------------------------

    for path in files[-2:]:

        try:

            path.unlink(
                missing_ok=True
            )

        except OSError:

            pass

    # ---------------------------------------------------------------
    # HIGH ENTROPY
    # ---------------------------------------------------------------

    entropy_file = (
        directory
        / "live_6c_entropy.bin"
    )

    entropy_file.write_bytes(
        os.urandom(
            4096
        )
    )

    print(
        "✓ REAL filesystem activity generated."
    )


# =====================================================================
# MAIN
# =====================================================================

def main() -> None:

    print("=" * 80)
    print(
        "LAYER 6C LIVE → LAYER 3 → LAYER 4 → LAYER 5 "
        "INTEGRATION TEST"
    )
    print("=" * 80)

    observer = None

    try:

        # =============================================================
        # 1. PREPARE
        # =============================================================

        print()
        print(
            "[1] Preparing isolated live test environment..."
        )

        if TEST_ROOT.exists():

            shutil.rmtree(
                TEST_ROOT,
                ignore_errors=True,
            )

        WATCHDOG_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

        print(
            f"Watchdog directory:\n"
            f"{WATCHDOG_DIR.resolve()}"
        )

        # =============================================================
        # 2. LAYER 2
        # =============================================================

        print()
        print(
            "[2] Creating Layer-2 behavioral window..."
        )

        window = BehavioralWindow(
            duration_seconds=TEST_DURATION
        )

        print(
            "✓ BehavioralWindow created."
        )

        # =============================================================
        # 3. WATCHDOG
        # =============================================================

        print()
        print(
            "[3] Creating REAL Watchdog observer..."
        )

        handler = (
            LiveWatchdogHandler(
                behavioral_window=
                    window
            )
        )

        observer = Observer()

        observer.schedule(
            handler,
            str(WATCHDOG_DIR),
            recursive=True,
        )

        print(
            "✓ Watchdog observer configured."
        )

        # =============================================================
        # 4. START
        # =============================================================

        print()
        print(
            "[4] Starting Layer-2 + Watchdog..."
        )

        window.start()

        observer.start()

        print(
            "✓ BehavioralWindow started."
        )

        print(
            "✓ Watchdog started."
        )

        time.sleep(
            0.5
        )

        # =============================================================
        # 5. ACTIVITY
        # =============================================================

        generate_test_activity(
            WATCHDOG_DIR
        )

        # =============================================================
        # 6. WAIT
        # =============================================================

        print()

        while not window.is_expired():

            print(
                "\rRemaining: "
                f"{window.remaining_seconds():.2f}s "
                f"| Watchdog events: "
                f"{handler.event_count}",
                end="",
            )

            time.sleep(
                0.15
            )

        print()

        # =============================================================
        # 7. STOP WATCHDOG
        # =============================================================

        print()
        print(
            "[7] Stopping Watchdog..."
        )

        observer.stop()

        observer.join(
            timeout=5
        )

        observer = None

        print(
            "✓ Watchdog stopped."
        )

        print(
            f"Watchdog events captured: "
            f"{handler.event_count}"
        )

        require(
            handler.event_count > 0,
            "No Watchdog events captured.",
        )

        # =============================================================
        # 8. LAYER 2 FINALIZE
        # =============================================================

        print()
        print(
            "[8] Finalizing Layer-2 telemetry..."
        )

        layer2_result = (
            window.finalize()
        )

        vector = (
            layer2_result[
                "vector"
            ]
        )

        features = (
            layer2_result[
                "features"
            ]
        )

        require(
            len(vector)
            == FEATURE_COUNT,
            (
                f"Expected {FEATURE_COUNT} "
                f"features, got {len(vector)}."
            ),
        )

        print(
            "✓ Layer-2 vector contains exactly 33 features."
        )

        require(
            set(features.keys())
            == set(FEATURE_NAMES),
            "Layer-2 feature names are incorrect.",
        )

        print(
            "✓ Layer-2 feature names validated."
        )

        # =============================================================
        # 9. LAYER 6A
        # =============================================================

        print()
        print(
            "[9] Preparing Layer-6A telemetry..."
        )

        layer6a = {

            "test_mode":
                True,

            "process_count":
                0,

            "accessible_processes":
                0,

            "new_processes":
                0,

            "terminated_processes":
                0,

            "cpu_usage_percent":
                0.0,

            "vssadmin_detected":
                False,

            "vss_activity_detected":
                False,

            "system_activity_detected":
                False,

            "suspicious_process_activity":
                False,
        }

        print(
            "✓ Layer-6A telemetry prepared."
        )

        # =============================================================
        # 10. LAYER 6B
        # =============================================================

        print()
        print(
            "[10] Preparing Layer-6B telemetry..."
        )

        layer6b = {

            "test_mode":
                True,

            "events_observed":
                0,

            "files_touched":
                0,

            "files_modified":
                0,

            "files_renamed":
                0,

            "files_deleted":
                0,

            "suspicious_activity":
                False,

            "honeypot_activity_detected":
                False,
        }

        print(
            "✓ Layer-6B telemetry prepared."
        )

        # =============================================================
        # 11. UNIFIED
        # =============================================================

        print()
        print(
            "[11] Building Layer-6C unified telemetry..."
        )

        unified = UnifiedTelemetry(

            jsonl_path=
                JSONL_PATH,

            auto_prediction=
                True,

            auto_risk_decision=
                True,

            auto_alert=
                True,

            alert_jsonl_path=
                ALERT_JSONL_PATH,
        )

        unified_record = (
            unified.build_and_save_record(

                layer2=
                    layer2_result,

                layer6a=
                    layer6a,

                layer6b=
                    layer6b,
            )
        )

        print(
            "✓ Unified record created."
        )

        # =============================================================
        # 12. LAYER 3
        # =============================================================

        print()
        print(
            "[12] Validating Layer-3 prediction..."
        )

        prediction = (
            unified_record.get(
                "prediction",
                {},
            )
        )

        print_json(
            "LAYER 3 PREDICTION",
            prediction,
        )

        require(
            prediction.get(
                "performed",
                False,
            ),
            "Layer 3 prediction was not performed.",
        )

        print(
            "✓ Layer 3 prediction performed."
        )

        require(
            prediction.get(
                "model"
            )
            == "RandomForestClassifier",
            "Unexpected Layer 3 model.",
        )

        print(
            "✓ RandomForestClassifier confirmed."
        )

        require(
            float(
                prediction.get(
                    "threshold"
                )
            )
            == 0.69,
            "Threshold is not locked at 0.69.",
        )

        print(
            "✓ Threshold 0.69 confirmed."
        )

        require(
            prediction.get(
                "version"
            )
            == "1.0.0",
            "Unexpected Layer 3 version.",
        )

        print(
            "✓ Layer 3 version 1.0.0 confirmed."
        )

        # =============================================================
        # 13. LAYER 4
        # =============================================================

        print()
        print(
            "[13] Validating Layer-4 risk decision..."
        )

        risk = (
            unified_record.get(
                "risk_decision",
                {},
            )
        )

        print_json(
            "LAYER 4 RISK DECISION",
            risk,
        )

        require(
            risk.get(
                "performed",
                False,
            ),
            "Layer 4 was not performed.",
        )

        print(
            "✓ Layer 4 risk decision performed."
        )

        require(
            risk.get(
                "risk_level"
            )
            in {
                "LOW",
                "GUARDED",
                "HIGH",
                "CRITICAL",
            },
            "Invalid Layer 4 risk level.",
        )

        print(
            f"✓ Risk level: "
            f"{risk['risk_level']}"
        )

        require(
            risk.get(
                "decision"
            )
            in {
                "NO_RANSOMWARE_DECISION",
                "RANSOMWARE_RISK",
            },
            "Invalid Layer 4 decision.",
        )

        print(
            f"✓ Final decision: "
            f"{risk['decision']}"
        )

        # =============================================================
        # 14. LAYER 5
        # =============================================================

        print()
        print(
            "[14] Validating Layer-5 alert..."
        )

        alert = (
            unified_record.get(
                "alert",
                {},
            )
        )

        print_json(
            "LAYER 5 ALERT",
            alert,
        )

        require(
            alert.get(
                "performed",
                False,
            ),
            (
                "Layer 5 alert was not generated."
            ),
        )

        print(
            "✓ Layer 5 alert generated."
        )

        require(
            isinstance(
                alert.get(
                    "alert_id"
                ),
                str,
            )
            and alert[
                "alert_id"
            ].startswith(
                "ALERT-"
            ),
            "Invalid Layer 5 alert ID.",
        )

        print(
            f"✓ Alert ID: "
            f"{alert['alert_id']}"
        )

        require(
            alert.get(
                "severity"
            )
            in {
                "INFO",
                "WARNING",
                "ALERT",
                "CRITICAL",
            },
            "Invalid Layer 5 severity.",
        )

        print(
            f"✓ Severity: "
            f"{alert['severity']}"
        )

        require(
            alert.get(
                "risk_level"
            )
            == risk.get(
                "risk_level"
            ),
            (
                "Layer 5 risk level does not match "
                "Layer 4."
            ),
        )

        print(
            "✓ Layer 5 risk level matches Layer 4."
        )

        require(
            float(
                alert.get(
                    "risk_score"
                )
            )
            == float(
                risk.get(
                    "risk_score"
                )
            ),
            (
                "Layer 5 risk score does not match "
                "Layer 4."
            ),
        )

        print(
            "✓ Layer 5 risk score matches Layer 4."
        )

        require(
            isinstance(
                alert.get(
                    "recommended_action"
                ),
                str,
            ),
            "Layer 5 recommended action missing.",
        )

        print(
            f"✓ Recommended action: "
            f"{alert['recommended_action']}"
        )

        # =============================================================
        # 15. PERSISTENCE
        # =============================================================

        print()
        print(
            "[15] Validating persisted records..."
        )

        require(
            JSONL_PATH.exists(),
            "Unified telemetry JSONL missing.",
        )

        print(
            "✓ Unified JSONL exists."
        )

        latest = (
            unified.read_latest_record()
        )

        require(
            latest is not None,
            "Latest unified record missing.",
        )

        # Layer 3
        require(
            latest.get(
                "prediction",
                {},
            ).get(
                "performed",
                False,
            ),
            "Persisted Layer 3 prediction missing.",
        )

        print(
            "✓ Persisted Layer 3 prediction."
        )

        # Layer 4
        require(
            latest.get(
                "risk_decision",
                {},
            ).get(
                "performed",
                False,
            ),
            "Persisted Layer 4 decision missing.",
        )

        print(
            "✓ Persisted Layer 4 risk decision."
        )

        # Layer 5
        persisted_alert = (
            latest.get(
                "alert",
                {},
            )
        )

        require(
            persisted_alert.get(
                "performed",
                False,
            ),
            "Persisted Layer 5 alert missing.",
        )

        print(
            "✓ Persisted Layer 5 alert."
        )

        # -------------------------------------------------------------
        # Alert JSONL
        # -------------------------------------------------------------

        require(
            ALERT_JSONL_PATH.exists(),
            "Alert JSONL missing.",
        )

        print(
            "✓ Alert JSONL exists."
        )

        latest_alert = (
            unified
            .alert_engine
            .read_latest_alert()
        )

        require(
            latest_alert is not None,
            "Latest alert could not be read.",
        )

        print(
            "✓ Latest persisted alert verified."
        )

        # =============================================================
        # 16. COMPLETE STRUCTURE
        # =============================================================

        print()
        print(
            "[16] Validating complete unified record..."
        )

        required_sections = [
            "timestamp",
            "telemetry_layer",
            "layer2",
            "layer6a",
            "layer6b",
            "prediction",
            "risk_decision",
            "alert",
        ]

        for section in required_sections:

            require(
                section in unified_record,
                (
                    f"Missing unified section: "
                    f"{section}"
                ),
            )

            print(
                f"✓ {section} section present."
            )

        # =============================================================
        # FINAL
        # =============================================================

        print()
        print("=" * 80)
        print(
            "LAYER 6C → LAYER 3 → LAYER 4 → LAYER 5 "
            "LIVE INTEGRATION TEST PASSED"
        )
        print("=" * 80)

        print()
        print(
            "Verified:"
        )

        print(
            "✓ REAL Watchdog filesystem monitoring"
        )

        print(
            "✓ Layer 2 behavioral telemetry"
        )

        print(
            "✓ 33-feature Layer-2 vector"
        )

        print(
            "✓ Layer 6A telemetry"
        )

        print(
            "✓ Layer 6B telemetry"
        )

        print(
            "✓ Layer 6C unified record"
        )

        print(
            "✓ Layer 3 locked ML prediction"
        )

        print(
            "✓ Layer 4 risk decision"
        )

        print(
            "✓ Layer 5 alert generation"
        )

        print(
            "✓ Alert persistence"
        )

        print()
        print(
            f"Unified JSONL:\n"
            f"{JSONL_PATH}"
        )

        print()
        print(
            f"Alert JSONL:\n"
            f"{ALERT_JSONL_PATH}"
        )

        print("=" * 80)

    finally:

        if observer is not None:

            try:

                observer.stop()

                observer.join(
                    timeout=5
                )

            except Exception:
                pass

        # Preserve JSONL logs.
        # Remove only filesystem test contents.

        if WATCHDOG_DIR.exists():

            shutil.rmtree(
                WATCHDOG_DIR,
                ignore_errors=True,
            )


if __name__ == "__main__":
    main()