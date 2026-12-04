"""
MLRAN RANSOMWARE DETECTION

Layer 1 -> Layer 2 Integration

Watchdog filesystem monitoring
        |
        v
Layer 2 Behavioral Window
        |
        v
FeatureExtractor
        |
        v
33-feature behavioral vector
        |
        v
FeatureStorage

SAFE DEVELOPMENT / TESTING VERSION

This module:
    - monitors only the configured test folder
    - captures filesystem events
    - forwards events to Layer 2
    - generates behavioral features
    - stores Layer 2 telemetry

This module does NOT:
    - execute files
    - encrypt files
    - intentionally delete files
    - quarantine files
    - terminate processes
    - perform ransomware prediction
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


from ml_model.feature_extraction.feature_extractor import FeatureExtractor
from ml_model.feature_extraction.feature_schema import FEATURE_NAMES
from ml_model.monitoring.feature_storage import FeatureStorage


# ============================================================
# CONFIGURATION
# ============================================================

MONITORING_DIR = (
    PROJECT_ROOT
    / "monitoring"
    / "test_folder"
)

LOG_DIR = (
    PROJECT_ROOT
    / "monitoring"
    / "logs"
)

FILESYSTEM_LOG_FILE = (
    LOG_DIR
    / "filesystem_events.log"
)

BEHAVIORAL_LOG_FILE = (
    LOG_DIR
    / "behavioral_features.log"
)

WINDOW_SECONDS = 30


# ============================================================
# DIRECTORY SETUP
# ============================================================

MONITORING_DIR.mkdir(
    parents=True,
    exist_ok=True,
)

LOG_DIR.mkdir(
    parents=True,
    exist_ok=True,
)


# ============================================================
# LOGGING
# ============================================================

def write_event_log(message: str) -> None:
    """
    Print and persist a filesystem event.
    """

    print(message)

    with FILESYSTEM_LOG_FILE.open(
        "a",
        encoding="utf-8",
    ) as log_file:

        log_file.write(
            message + "\n"
        )


def write_feature_log(message: str) -> None:
    """
    Persist Layer 2 behavioral telemetry.
    """

    with BEHAVIORAL_LOG_FILE.open(
        "a",
        encoding="utf-8",
    ) as log_file:

        log_file.write(
            message + "\n"
        )


# ============================================================
# TIMESTAMP
# ============================================================

def timestamp() -> str:
    """
    Return readable timestamp.
    """

    return datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S.%f"
    )[:-3]


# ============================================================
# EVENT FORMAT
# ============================================================

def format_event(
    event_type: str,
    path: str,
    destination: str | None = None,
) -> str:

    message = (
        f"[{timestamp()}] "
        f"{event_type:<10} | "
        f"PATH: {path}"
    )

    if destination:
        message += (
            f" | DESTINATION: {destination}"
        )

    return message


# ============================================================
# LAYER 2 BEHAVIORAL WINDOW
# ============================================================

class BehavioralWindow:
    """
    Manages one Layer 2 behavioral window.

    Watchdog events
        ↓
    FeatureExtractor
        ↓
    33-feature vector
        ↓
    FeatureStorage
    """

    def __init__(
        self,
        window_seconds: float = WINDOW_SECONDS,
        storage: FeatureStorage | None = None,
    ) -> None:

        self.window_seconds = float(
            window_seconds
        )

        if self.window_seconds <= 0:
            raise ValueError(
                "window_seconds must be greater than zero."
            )

        self.extractor = FeatureExtractor(
            window_seconds=self.window_seconds
        )

        self.storage = (
            storage
            if storage is not None
            else FeatureStorage()
        )

        self.window_start = time.time()

    # ========================================================
    # ADD EVENT
    # ========================================================

    def add_event(
        self,
        event_type: str,
        file_path: str,
        timestamp_value: float | None = None,
    ) -> None:
        """
        Forward one Watchdog event to Layer 2.
        """

        if timestamp_value is None:
            timestamp_value = time.time()

        self.extractor.add_event(
            event_type=event_type,
            file_path=file_path,
            timestamp=timestamp_value,
        )

        self.check_window()

    # ========================================================
    # WINDOW CHECK
    # ========================================================

    def check_window(self) -> None:
        """
        Check whether the current behavioral
        window has expired.
        """

        elapsed = (
            time.time()
            - self.window_start
        )

        if elapsed >= self.window_seconds:

            self.flush()

    # ========================================================
    # FLUSH
    # ========================================================

    def flush(self) -> dict:
        """
        Finalize the current Layer 2 window.

        Produces:
            - named features
            - 33-feature vector
            - event count
            - window duration

        Then stores the result and starts
        a fresh window.
        """

        result = self.extractor.extract()

        features = result.get(
            "features",
            {}
        )

        vector = result.get(
            "vector",
            []
        )

        feature_count = result.get(
            "feature_count",
            len(vector)
        )

        events_observed = result.get(
            "events_observed",
            len(self.extractor.events)
        )

        print()
        print("=" * 70)
        print("BEHAVIORAL WINDOW COMPLETE")
        print("=" * 70)

        print(
            f"Window duration : "
            f"{self.window_seconds} seconds"
        )

        print(
            f"Events observed : "
            f"{events_observed}"
        )

        print(
            f"Feature count   : "
            f"{feature_count}"
        )

        print()
        print("BEHAVIORAL FEATURES")
        print("-" * 70)

        for name, value in features.items():

            print(
                f"{name:<40} : {value}"
            )

        print()
        print("FEATURE VECTOR")
        print("-" * 70)

        print(vector)

        print()
        print(
            f"Vector length   : "
            f"{len(vector)}"
        )

        print("=" * 70)

        # ----------------------------------------------------
        # Persist through FeatureStorage
        # ----------------------------------------------------

        try:

            self.storage.save_window(
                features=features,
                vector=vector,
                window_duration=self.window_seconds,
                events_observed=events_observed,
                feature_names=FEATURE_NAMES,
            )

            print()
            print("✓ Layer 2 feature window saved.")
            print(
                f"  JSONL: {self.storage.jsonl_path}"
            )
            print(
                f"  CSV  : {self.storage.csv_path}"
            )

        except Exception as exc:

            print()
            print(
                f"⚠ FeatureStorage error: {exc}"
            )

        # ----------------------------------------------------
        # Behavioral text log
        # ----------------------------------------------------

        feature_log_entry = (
            f"\n[{timestamp()}] "
            f"BEHAVIORAL WINDOW\n"
        )

        feature_log_entry += (
            f"events_observed={events_observed}\n"
        )

        feature_log_entry += (
            f"feature_count={feature_count}\n"
        )

        feature_log_entry += (
            f"vector={vector}\n"
        )

        for name, value in features.items():

            feature_log_entry += (
                f"{name}={value}\n"
            )

        write_feature_log(
            feature_log_entry
        )

        # ----------------------------------------------------
        # Reset extractor
        # ----------------------------------------------------

        self.extractor.reset_window()

        self.window_start = time.time()

        return result


# ============================================================
# WATCHDOG EVENT HANDLER
# ============================================================

class RansomwareEventHandler(
    FileSystemEventHandler
):
    """
    Receives Watchdog filesystem events
    and forwards them into Layer 2.
    """

    def __init__(
        self,
        behavioral_window: BehavioralWindow,
    ) -> None:

        super().__init__()

        self.behavioral_window = (
            behavioral_window
        )

    # ========================================================
    # CREATED
    # ========================================================

    def on_created(self, event):

        if event.is_directory:
            return

        path = event.src_path

        message = format_event(
            "CREATED",
            path,
        )

        write_event_log(message)

        self.behavioral_window.add_event(
            event_type="CREATED",
            file_path=path,
        )

    # ========================================================
    # MODIFIED
    # ========================================================

    def on_modified(self, event):

        if event.is_directory:
            return

        path = event.src_path

        message = format_event(
            "MODIFIED",
            path,
        )

        write_event_log(message)

        self.behavioral_window.add_event(
            event_type="MODIFIED",
            file_path=path,
        )

    # ========================================================
    # DELETED
    # ========================================================

    def on_deleted(self, event):

        if event.is_directory:
            return

        path = event.src_path

        message = format_event(
            "DELETED",
            path,
        )

        write_event_log(message)

        self.behavioral_window.add_event(
            event_type="DELETED",
            file_path=path,
        )

    # ========================================================
    # MOVED / RENAMED
    # ========================================================

    def on_moved(self, event):

        if event.is_directory:
            return

        source_path = event.src_path

        destination_path = event.dest_path

        message = format_event(
            "MOVED",
            source_path,
            destination_path,
        )

        write_event_log(message)

        # Current FeatureExtractor accepts
        # event_type + file_path + timestamp.
        #
        # The destination is therefore represented
        # through the MOVED event itself.

        self.behavioral_window.add_event(
            event_type="MOVED",
            file_path=source_path,
        )


# ============================================================
# MAIN
# ============================================================

def main() -> None:

    print()
    print("=" * 70)
    print("MLRAN RANSOMWARE DETECTION")
    print("WATCHDOG -> FEATURE EXTRACTOR")
    print("=" * 70)

    # ========================================================
    # CONFIGURATION
    # ========================================================

    print()
    print("[1] Monitoring configuration")
    print()

    print(
        f"Monitoring directory : "
        f"{MONITORING_DIR}"
    )

    print(
        f"Filesystem log       : "
        f"{FILESYSTEM_LOG_FILE}"
    )

    print(
        f"Feature log          : "
        f"{BEHAVIORAL_LOG_FILE}"
    )

    print(
        f"Behavior window      : "
        f"{WINDOW_SECONDS} seconds"
    )

    # ========================================================
    # FEATURE STORAGE
    # ========================================================

    print()
    print(
        "[2] Initializing Layer 2 FeatureExtractor..."
    )

    storage = FeatureStorage()

    behavioral_window = BehavioralWindow(
        window_seconds=WINDOW_SECONDS,
        storage=storage,
    )

    print(
        "FeatureExtractor initialized successfully."
    )

    print(
        f"Feature schema count : "
        f"{len(FEATURE_NAMES)}"
    )

    # ========================================================
    # WATCHDOG
    # ========================================================

    print()
    print(
        "[3] Initializing Watchdog..."
    )

    event_handler = RansomwareEventHandler(
        behavioral_window=behavioral_window
    )

    observer = Observer()

    observer.schedule(
        event_handler,
        str(MONITORING_DIR),
        recursive=True,
    )

    observer.start()

    print(
        "Watchdog observer started successfully."
    )

    # ========================================================
    # START MONITORING
    # ========================================================

    print()
    print(
        "[4] Monitoring started"
    )

    print()

    print(
        "Create, modify, rename, or delete "
        "files inside:"
    )

    print()

    print(
        MONITORING_DIR
    )

    print()

    print(
        "Watchdog events are sent directly to:"
    )

    print(
        "FeatureExtractor -> Behavioral Window"
    )

    print()

    print(
        "Behavioral features are generated every "
        f"{WINDOW_SECONDS} seconds."
    )

    print()

    print(
        "Press CTRL+C to stop monitoring."
    )

    print()

    # ========================================================
    # MONITOR LOOP
    # ========================================================

    try:

        while True:

            time.sleep(1)

            behavioral_window.check_window()

    except KeyboardInterrupt:

        print()

        print(
            "Stopping Watchdog monitor..."
        )

    finally:

        # ----------------------------------------------------
        # Flush final window
        # ----------------------------------------------------

        if behavioral_window.extractor.events:

            print()

            print(
                "Processing final behavioral window..."
            )

            try:

                behavioral_window.flush()

            except Exception as exc:

                print(
                    f"⚠ Final window error: {exc}"
                )

        # ----------------------------------------------------
        # Stop observer
        # ----------------------------------------------------

        observer.stop()

        observer.join()

        print()

        print(
            "Watchdog monitor stopped."
        )

        print(
            "Feature extraction stopped."
        )

        print()

        print("=" * 70)
        print(
            "MONITORING SESSION COMPLETE"
        )
        print("=" * 70)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    main()