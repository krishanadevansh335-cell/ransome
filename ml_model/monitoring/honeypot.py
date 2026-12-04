"""
Layer 6B - Honeypot Telemetry

Purpose
-------
Deploys harmless decoy files into a monitored directory and records
filesystem activity against those files.

The honeypot is telemetry-only.

It does NOT:
- execute suspicious files
- decrypt files
- terminate processes
- make ransomware predictions
- block activity

Pipeline
--------
Honeypot
    ↓
Watchdog filesystem events
    ↓
Honeypot telemetry
    ↓
Layer 6C Unified Telemetry
"""

import json
import time
import shutil

from pathlib import Path
from collections import Counter
from typing import Dict, Any, List, Optional

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ============================================================
# HONEYPOT EVENT HANDLER
# ============================================================

class HoneypotEventHandler(FileSystemEventHandler):
    """
    Captures filesystem activity involving honeypot files.
    """

    def __init__(self, honeypot):
        super().__init__()

        self.honeypot = honeypot

    # --------------------------------------------------------
    # CREATED
    # --------------------------------------------------------

    def on_created(self, event):

        if event.is_directory:
            return

        self.honeypot._record_event(
            event_type="CREATED",
            path=event.src_path
        )

    # --------------------------------------------------------
    # MODIFIED
    # --------------------------------------------------------

    def on_modified(self, event):

        if event.is_directory:
            return

        self.honeypot._record_event(
            event_type="MODIFIED",
            path=event.src_path
        )

    # --------------------------------------------------------
    # DELETED
    # --------------------------------------------------------

    def on_deleted(self, event):

        if event.is_directory:
            return

        self.honeypot._record_event(
            event_type="DELETED",
            path=event.src_path
        )

    # --------------------------------------------------------
    # MOVED / RENAMED
    # --------------------------------------------------------

    def on_moved(self, event):

        if event.is_directory:
            return

        self.honeypot._record_event(
            event_type="MOVED",
            path=event.dest_path,
            old_path=event.src_path
        )


# ============================================================
# HONEYPOT
# ============================================================

class Honeypot:
    """
    Layer 6B honeypot telemetry collector.
    """

    def __init__(
        self,
        honeypot_directory: str = "monitoring/test_honeypot",
        log_directory: str = "monitoring/logs/honeypot",
    ):

        self.honeypot_directory = Path(
            honeypot_directory
        )

        self.log_directory = Path(
            log_directory
        )

        self.log_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.telemetry_path = (
            self.log_directory /
            "honeypot_telemetry.jsonl"
        )

        self.observer: Optional[Observer] = None

        self.is_active = False

        self.events: List[Dict[str, Any]] = []

        self.deployed_files: List[str] = []

        self.start_time: Optional[float] = None
        self.stop_time: Optional[float] = None

    # ========================================================
    # DEPLOY DECOYS
    # ========================================================

    def deploy_decoys(self) -> None:
        """
        Create harmless decoy files.
        """

        self.honeypot_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        decoys = {
            "financial_records.xlsx":
                "Honeypot financial record\n",

            "backup_credentials.txt":
                "Honeypot decoy credentials\n",

            "employee_salaries.csv":
                "employee,salary\n",

            "customer_database.sql":
                "-- Honeypot database backup\n",

            "company_backup.zip":
                "Honeypot archive placeholder\n",
        }

        self.deployed_files = []

        for filename, content in decoys.items():

            path = (
                self.honeypot_directory /
                filename
            )

            path.write_text(
                content,
                encoding="utf-8"
            )

            self.deployed_files.append(
                str(path.resolve())
            )

    # ========================================================
    # START
    # ========================================================

    def start(self) -> None:
        """
        Deploy decoys and begin Watchdog monitoring.
        """

        if self.is_active:
            return

        self.deploy_decoys()

        self.events.clear()

        self.start_time = time.time()
        self.stop_time = None

        handler = HoneypotEventHandler(self)

        self.observer = Observer()

        self.observer.schedule(
            handler,
            str(self.honeypot_directory),
            recursive=True
        )

        self.observer.start()

        self.is_active = True

    # ========================================================
    # RECORD EVENT
    # ========================================================

    def _record_event(
        self,
        event_type: str,
        path: str,
        old_path: Optional[str] = None,
    ) -> None:

        if not self.is_active:
            return

        resolved_path = str(
            Path(path).resolve()
        )

        # Ignore files outside honeypot directory.
        try:

            Path(resolved_path).relative_to(
                self.honeypot_directory.resolve()
            )

        except ValueError:

            return

        timestamp = time.time()

        event = {
            "timestamp": timestamp,
            "event_type": event_type,
            "path": resolved_path,
        }

        if old_path is not None:
            event["old_path"] = str(
                Path(old_path).resolve()
            )

        self.events.append(event)

        print(
            f"HONEYPOT → "
            f"{event_type:<8} "
            f"{resolved_path}"
        )

    # ========================================================
    # STOP
    # ========================================================

    def stop(self) -> None:
        """
        Stop Watchdog monitoring.
        """

        if not self.is_active:
            return

        self.is_active = False

        self.stop_time = time.time()

        if self.observer is not None:

            self.observer.stop()

            self.observer.join(
                timeout=5
            )

            self.observer = None

    # ========================================================
    # TELEMETRY
    # ========================================================

    def get_telemetry(self) -> Dict[str, Any]:
        """
        Return the complete current honeypot telemetry.

        This method is intentionally safe to call after stop().
        """

        now = time.time()

        if self.start_time is None:

            duration = 0.0

        else:

            end_time = (
                self.stop_time
                if self.stop_time is not None
                else now
            )

            duration = max(
                end_time - self.start_time,
                0.001
            )

        event_types = Counter(
            event["event_type"]
            for event in self.events
        )

        touched_files = set()

        for event in self.events:

            touched_files.add(
                event["path"]
            )

            if event.get("old_path"):

                touched_files.add(
                    event["old_path"]
                )

        event_count = len(
            self.events
        )

        activity_rate = (
            event_count / duration
            if duration > 0
            else 0.0
        )

        # Honeypot activity is considered suspicious
        # when a decoy is modified, moved or deleted.
        suspicious_activity = (
            event_types["MODIFIED"] > 0
            or event_types["MOVED"] > 0
            or event_types["DELETED"] > 0
        )

        telemetry = {

            # ------------------------------------------------
            # Identity
            # ------------------------------------------------

            "layer": "6B",

            "component": "honeypot",

            "timestamp": time.time(),

            # ------------------------------------------------
            # State
            # ------------------------------------------------

            "honeypot_active": self.is_active,

            "is_active": self.is_active,

            "honeypot_directory": str(
                self.honeypot_directory.resolve()
            ),

            # ------------------------------------------------
            # Deployment
            # ------------------------------------------------

            "files_deployed": len(
                self.deployed_files
            ),

            "deployed_files": list(
                self.deployed_files
            ),

            # ------------------------------------------------
            # Event telemetry
            # ------------------------------------------------

            "events_observed": event_count,

            "event_count": event_count,

            "files_touched": len(
                touched_files
            ),

            "files_created": event_types[
                "CREATED"
            ],

            "files_modified": event_types[
                "MODIFIED"
            ],

            "files_renamed": event_types[
                "MOVED"
            ],

            "files_deleted": event_types[
                "DELETED"
            ],

            # ------------------------------------------------
            # Rates
            # ------------------------------------------------

            "activity_rate": activity_rate,

            "window_duration": duration,

            # ------------------------------------------------
            # Detection signal
            # ------------------------------------------------

            "suspicious_activity":
                suspicious_activity,

            # ------------------------------------------------
            # Raw events
            # ------------------------------------------------

            "events": list(
                self.events
            ),
        }

        return telemetry

    # ========================================================
    # SAVE TELEMETRY
    # ========================================================

    def save_telemetry(
        self,
        telemetry: Optional[
            Dict[str, Any]
        ] = None,
    ) -> str:
        """
        Save telemetry as JSONL.

        Returns:
            Path to saved JSONL file.
        """

        if telemetry is None:

            telemetry = (
                self.get_telemetry()
            )

        with self.telemetry_path.open(
            "a",
            encoding="utf-8"
        ) as file:

            json.dump(
                telemetry,
                file,
                ensure_ascii=False
            )

            file.write("\n")

        return str(
            self.telemetry_path
        )

    # ========================================================
    # CLEANUP
    # ========================================================

    def cleanup(self) -> None:
        """
        Remove honeypot test directory.

        Only use this for the controlled test honeypot.
        """

        if self.is_active:

            self.stop()

        if self.honeypot_directory.exists():

            shutil.rmtree(
                self.honeypot_directory,
                ignore_errors=True
            )

    # ========================================================
    # TEST
    # ========================================================


if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 6B - HONEYPOT TELEMETRY TEST")
    print("=" * 70)

    honeypot = Honeypot()

    # --------------------------------------------------------
    # START
    # --------------------------------------------------------

    print("\n[1] Starting honeypot...")

    honeypot.start()

    print("✓ Honeypot started.")

    print(
        f"Honeypot directory:\n"
        f"{honeypot.honeypot_directory.resolve()}"
    )

    print(
        f"Decoy files deployed: "
        f"{len(honeypot.deployed_files)}"
    )

    # Give Watchdog time to initialize.
    time.sleep(1)

    # --------------------------------------------------------
    # CONTROLLED ACTIVITY
    # --------------------------------------------------------

    print(
        "\n[2] Generating controlled honeypot activity..."
    )

    original = (
        honeypot.honeypot_directory /
        "financial_records.xlsx"
    )

    renamed = (
        honeypot.honeypot_directory /
        "financial_records_test.xlsx"
    )

    print(
        "Modifying: financial_records.xlsx"
    )

    original.write_text(
        "Controlled honeypot modification\n",
        encoding="utf-8"
    )

    time.sleep(0.5)

    print(
        "Renaming: financial_records.xlsx "
        "→ financial_records_test.xlsx"
    )

    original.rename(
        renamed
    )

    time.sleep(0.5)

    print(
        "Deleting: financial_records_test.xlsx"
    )

    renamed.unlink()

    time.sleep(1)

    print(
        "✓ Controlled honeypot activity completed."
    )

    # --------------------------------------------------------
    # STOP
    # --------------------------------------------------------

    print(
        "\n[3] Stopping honeypot monitoring..."
    )

    honeypot.stop()

    print(
        "✓ Honeypot monitoring stopped."
    )

    # --------------------------------------------------------
    # TELEMETRY
    # --------------------------------------------------------

    telemetry = (
        honeypot.get_telemetry()
    )

    print(
        "\n## HONEYPOT TELEMETRY"
    )

    print(
        f"Honeypot active       : "
        f"{telemetry['honeypot_active']}"
    )

    print(
        f"Files deployed        : "
        f"{telemetry['files_deployed']}"
    )

    print(
        f"Events observed       : "
        f"{telemetry['events_observed']}"
    )

    print(
        f"Files touched         : "
        f"{telemetry['files_touched']}"
    )

    print(
        f"Files created         : "
        f"{telemetry['files_created']}"
    )

    print(
        f"Files modified        : "
        f"{telemetry['files_modified']}"
    )

    print(
        f"Files renamed         : "
        f"{telemetry['files_renamed']}"
    )

    print(
        f"Files deleted         : "
        f"{telemetry['files_deleted']}"
    )

    print(
        f"Activity rate         : "
        f"{telemetry['activity_rate']:.3f} events/sec"
    )

    print(
        f"Suspicious activity   : "
        f"{telemetry['suspicious_activity']}"
    )

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    print("\n[4] Validation")

    if telemetry["events_observed"] > 0:
        print(
            "✓ Honeypot interactions were captured."
        )
    else:
        print(
            "✗ No honeypot interactions captured."
        )

    if telemetry["files_modified"] > 0:
        print(
            "✓ Honeypot modification detected."
        )
    else:
        print(
            "✗ Honeypot modification not detected."
        )

    if telemetry["files_renamed"] > 0:
        print(
            "✓ Honeypot rename detected."
        )
    else:
        print(
            "✗ Honeypot rename not detected."
        )

    if telemetry["files_deleted"] > 0:
        print(
            "✓ Honeypot deletion detected."
        )
    else:
        print(
            "✗ Honeypot deletion not detected."
        )

    if telemetry["suspicious_activity"]:
        print(
            "✓ Honeypot generated suspicious activity telemetry."
        )
    else:
        print(
            "✗ Suspicious activity was not detected."
        )

    # --------------------------------------------------------
    # SAVE
    # --------------------------------------------------------

    print(
        "\n[5] Saving honeypot telemetry..."
    )

    saved_path = (
        honeypot.save_telemetry(
            telemetry
        )
    )

    print(
        f"✓ Telemetry saved:\n"
        f"{saved_path}"
    )

    # --------------------------------------------------------
    # CLEANUP
    # --------------------------------------------------------

    print(
        "\n[6] Cleaning honeypot files..."
    )

    honeypot.cleanup()

    print(
        "✓ Honeypot test directory cleaned."
    )

    print(
        "\n" + "=" * 70
    )

    print(
        "HONEYPOT TELEMETRY TEST COMPLETE"
    )

    print(
        "=" * 70
    )