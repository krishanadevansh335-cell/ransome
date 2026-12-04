"""
Layer 6 Telemetry Storage

Stores Layer 6 system-activity and honeypot telemetry.

Outputs:
    monitoring/logs/telemetry/system_activity.jsonl
    monitoring/logs/telemetry/honeypot_events.jsonl

This module does NOT:
    - monitor the system
    - monitor the honeypot
    - make predictions

It only persists telemetry already collected by Layer 6.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional


class TelemetryStorage:
    """
    Store Layer 6 telemetry as structured JSONL records.
    """

    def __init__(
        self,
        output_directory: str = "monitoring/logs/telemetry"
    ):
        self.output_directory = Path(output_directory)

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True
        )

        self.system_activity_path = (
            self.output_directory /
            "system_activity.jsonl"
        )

        self.honeypot_events_path = (
            self.output_directory /
            "honeypot_events.jsonl"
        )

    # =========================================================
    # INTERNAL JSONL WRITER
    # =========================================================

    def _append_jsonl(
        self,
        path: Path,
        record: Dict[str, Any]
    ) -> None:
        """
        Append one structured record to a JSONL file.
        """

        with path.open(
            "a",
            encoding="utf-8"
        ) as file:

            json.dump(
                record,
                file,
                ensure_ascii=False
            )

            file.write("\n")

    # =========================================================
    # SYSTEM ACTIVITY
    # =========================================================

    def save_system_activity(
        self,
        telemetry: Dict[str, Any]
    ) -> None:
        """
        Save one Layer 6A system-activity telemetry record.
        """

        record = {
            "timestamp": datetime.now().isoformat(
                timespec="milliseconds"
            ),

            "telemetry_type": "system_activity",

            "telemetry": telemetry,
        }

        self._append_jsonl(
            self.system_activity_path,
            record
        )

    # =========================================================
    # HONEYPOT EVENTS
    # =========================================================

    def save_honeypot_events(
        self,
        events: List[Dict[str, Any]],
        summary: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Save honeypot events and optional summary.

        Each call creates one complete structured record.
        """

        record = {
            "timestamp": datetime.now().isoformat(
                timespec="milliseconds"
            ),

            "telemetry_type": "honeypot",

            "event_count": len(events),

            "events": events,

            "summary": summary or {},
        }

        self._append_jsonl(
            self.honeypot_events_path,
            record
        )

    # =========================================================
    # PATHS
    # =========================================================

    def get_paths(self) -> Dict[str, str]:
        """
        Return telemetry storage paths.
        """

        return {
            "system_activity": str(
                self.system_activity_path
            ),

            "honeypot_events": str(
                self.honeypot_events_path
            ),
        }


# =============================================================
# TEST
# =============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 6 TELEMETRY STORAGE TEST")
    print("=" * 70)

    storage = TelemetryStorage()

    print("\n[1] Telemetry storage initialized")

    paths = storage.get_paths()

    print(
        f"System activity: "
        f"{paths['system_activity']}"
    )

    print(
        f"Honeypot events : "
        f"{paths['honeypot_events']}"
    )

    # ---------------------------------------------------------
    # Synthetic system telemetry
    # ---------------------------------------------------------

    system_telemetry = {
        "process_count": 350,
        "accessible_process_count": 350,
        "new_process_count": 1,
        "terminated_process_count": 0,
        "running_process_count": 345,
        "sleeping_process_count": 0,
        "cpu_usage_percent": 12.5,
        "memory_usage_percent": 85.4,
        "vssadmin_detected": False,
        "vss_activity_detected": False,
        "vss_events": [],
    }

    print("\n[2] Saving system activity telemetry...")

    storage.save_system_activity(
        system_telemetry
    )

    print("✓ System telemetry saved")

    # ---------------------------------------------------------
    # Synthetic honeypot telemetry
    # ---------------------------------------------------------

    honeypot_events = [
        {
            "event_type": "MODIFIED",
            "file_path": "financial_records.xlsx",
            "timestamp": 1234567890.0,
        },
        {
            "event_type": "MOVED",
            "file_path": "financial_records_test.xlsx",
            "timestamp": 1234567891.0,
        },
        {
            "event_type": "DELETED",
            "file_path": "financial_records_test.xlsx",
            "timestamp": 1234567892.0,
        },
    ]

    honeypot_summary = {
        "files_deployed": 5,
        "files_touched": 2,
        "files_created": 0,
        "files_modified": 1,
        "files_renamed": 1,
        "files_deleted": 1,
        "suspicious_activity": True,
    }

    print("\n[3] Saving honeypot telemetry...")

    storage.save_honeypot_events(
        events=honeypot_events,
        summary=honeypot_summary
    )

    print("✓ Honeypot telemetry saved")

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    print("\n[4] Validation")

    if storage.system_activity_path.exists():
        print("✓ System activity JSONL exists")
    else:
        print("✗ System activity JSONL missing")

    if storage.honeypot_events_path.exists():
        print("✓ Honeypot JSONL exists")
    else:
        print("✗ Honeypot JSONL missing")

    print("\nStorage paths:")

    print(
        f"System activity: "
        f"{storage.system_activity_path}"
    )

    print(
        f"Honeypot events : "
        f"{storage.honeypot_events_path}"
    )

    print("\n" + "=" * 70)
    print("LAYER 6 TELEMETRY STORAGE TEST COMPLETE")
    print("=" * 70)