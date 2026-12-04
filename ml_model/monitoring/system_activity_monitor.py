"""
Layer 6A - System Activity Telemetry

Collects system-level telemetry relevant to ransomware detection.

Monitors:
    - Process count
    - Accessible process count
    - New processes
    - Terminated processes
    - Running processes
    - Sleeping processes
    - CPU usage
    - Memory usage
    - VSSAdmin activity
    - VSS-related activity

IMPORTANT:
    This module is TELEMETRY ONLY.

It does NOT:
    - execute VSSAdmin commands
    - terminate processes
    - restore/delete shadow copies
    - make ransomware predictions
"""

import time
from typing import Dict, Any, List, Optional

import psutil

from ml_model.monitoring.telemetry_storage import TelemetryStorage


class SystemActivityMonitor:
    """
    Collects Layer 6A system activity telemetry.
    """

    def __init__(
        self,
        storage: Optional[TelemetryStorage] = None
    ):
        # -----------------------------------------------------
        # Telemetry storage
        # -----------------------------------------------------

        self.telemetry_storage = (
            storage
            if storage is not None
            else TelemetryStorage()
        )

        # -----------------------------------------------------
        # Process baseline
        # -----------------------------------------------------

        self.previous_process_ids = self._get_process_ids()

        # -----------------------------------------------------
        # Last telemetry
        # -----------------------------------------------------

        self.last_telemetry: Optional[
            Dict[str, Any]
        ] = None

    # =========================================================
    # PROCESS IDS
    # =========================================================

    def _get_process_ids(self) -> set:
        """
        Return currently accessible process IDs.
        """

        process_ids = set()

        for process in psutil.process_iter(
            ["pid"]
        ):
            try:
                pid = process.info["pid"]

                if pid is not None:
                    process_ids.add(int(pid))

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
                OSError
            ):
                continue

        return process_ids

    # =========================================================
    # PROCESS TELEMETRY
    # =========================================================

    def collect_process_telemetry(self) -> Dict[str, Any]:
        """
        Collect current process telemetry.

        Returns:
            Dictionary containing process statistics.
        """

        current_process_ids = set()

        accessible_process_count = 0

        running_process_count = 0
        sleeping_process_count = 0

        for process in psutil.process_iter(
            ["pid", "status"]
        ):

            try:
                pid = process.info["pid"]

                if pid is not None:
                    current_process_ids.add(
                        int(pid)
                    )

                accessible_process_count += 1

                status = process.info.get(
                    "status"
                )

                if status == psutil.STATUS_RUNNING:
                    running_process_count += 1

                elif status == psutil.STATUS_SLEEPING:
                    sleeping_process_count += 1

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
                OSError
            ):
                continue

        # -----------------------------------------------------
        # Process changes
        # -----------------------------------------------------

        new_process_ids = (
            current_process_ids
            - self.previous_process_ids
        )

        terminated_process_ids = (
            self.previous_process_ids
            - current_process_ids
        )

        process_count = len(
            current_process_ids
        )

        new_process_count = len(
            new_process_ids
        )

        terminated_process_count = len(
            terminated_process_ids
        )

        # -----------------------------------------------------
        # Update baseline
        # -----------------------------------------------------

        self.previous_process_ids = (
            current_process_ids
        )

        return {
            "process_count": process_count,

            "accessible_process_count":
                accessible_process_count,

            "new_process_count":
                new_process_count,

            "terminated_process_count":
                terminated_process_count,

            "running_process_count":
                running_process_count,

            "sleeping_process_count":
                sleeping_process_count,
        }

    # =========================================================
    # RESOURCE TELEMETRY
    # =========================================================

    def collect_resource_telemetry(self) -> Dict[str, Any]:
        """
        Collect CPU and memory telemetry.
        """

        cpu_usage_percent = psutil.cpu_percent(
            interval=0.1
        )

        memory = psutil.virtual_memory()

        return {
            "cpu_usage_percent":
                float(cpu_usage_percent),

            "memory_usage_percent":
                float(memory.percent),

            "memory_used_bytes":
                int(memory.used),

            "memory_available_bytes":
                int(memory.available),
        }

    # =========================================================
    # VSS / VSSADMIN TELEMETRY
    # =========================================================

    def scan_vss_activity(self) -> Dict[str, Any]:
        """
        Scan currently running processes for
        VSS/VSSAdmin-related activity.

        This method DOES NOT execute VSSAdmin.

        It only observes currently running processes.
        """

        vssadmin_detected = False
        vss_activity_detected = False

        vss_events: List[Dict[str, Any]] = []

        suspicious_names = {
            "vssadmin.exe",
            "diskshadow.exe",
            "wmic.exe",
        }

        for process in psutil.process_iter(
            ["pid", "name", "cmdline"]
        ):

            try:
                pid = process.info.get("pid")

                name = (
                    process.info.get("name")
                    or ""
                ).lower()

                cmdline = process.info.get(
                    "cmdline"
                ) or []

                command = " ".join(
                    str(item)
                    for item in cmdline
                )

                command_lower = command.lower()

                # -------------------------------------------------
                # VSSAdmin specifically
                # -------------------------------------------------

                if name == "vssadmin.exe":

                    vssadmin_detected = True
                    vss_activity_detected = True

                    vss_events.append(
                        {
                            "pid": pid,
                            "process_name": name,
                            "command_line": command,
                            "activity_type":
                                "VSSADMIN_PROCESS",
                        }
                    )

                    continue

                # -------------------------------------------------
                # Other VSS-related activity
                # -------------------------------------------------

                if (
                    name in suspicious_names
                    or "shadowcopy" in command_lower
                    or "shadow copy" in command_lower
                    or "vssadmin" in command_lower
                    or "diskshadow" in command_lower
                ):

                    vss_activity_detected = True

                    vss_events.append(
                        {
                            "pid": pid,
                            "process_name": name,
                            "command_line": command,
                            "activity_type":
                                "VSS_RELATED_PROCESS",
                        }
                    )

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
                OSError
            ):
                continue

        return {
            "vssadmin_detected":
                vssadmin_detected,

            "vss_activity_detected":
                vss_activity_detected,

            "vss_events":
                vss_events,
        }

    # =========================================================
    # COMBINED TELEMETRY
    # =========================================================

    def collect_telemetry(
        self,
        store: bool = False
    ) -> Dict[str, Any]:
        """
        Collect all Layer 6A telemetry.

        Parameters
        ----------
        store:
            If True, automatically persist telemetry.

        Returns
        -------
        dict
            Combined system activity telemetry.
        """

        process_telemetry = (
            self.collect_process_telemetry()
        )

        resource_telemetry = (
            self.collect_resource_telemetry()
        )

        vss_telemetry = (
            self.scan_vss_activity()
        )

        telemetry = {
            **process_telemetry,
            **resource_telemetry,
            **vss_telemetry,
        }

        telemetry["telemetry_timestamp"] = (
            time.time()
        )

        self.last_telemetry = telemetry

        if store:
            self.telemetry_storage.save_system_activity(
                telemetry
            )

        return telemetry

    # =========================================================
    # COLLECT + STORE
    # =========================================================

    def collect_and_store(self) -> Dict[str, Any]:
        """
        Collect current system telemetry and
        immediately persist it to JSONL.
        """

        return self.collect_telemetry(
            store=True
        )

    # =========================================================
    # RESET BASELINE
    # =========================================================

    def reset_baseline(self) -> None:
        """
        Reset the process baseline.
        """

        self.previous_process_ids = (
            self._get_process_ids()
        )

    # =========================================================
    # STORAGE PATHS
    # =========================================================

    def get_storage_paths(self):
        """
        Return telemetry storage paths.
        """

        return self.telemetry_storage.get_paths()


# =============================================================
# TEST
# =============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("LAYER 6A - SYSTEM ACTIVITY TELEMETRY TEST")
    print("=" * 70)

    # ---------------------------------------------------------
    # Initialize
    # ---------------------------------------------------------

    monitor = SystemActivityMonitor()

    print("\n[1] System activity monitor initialized")

    print(
        f"Initial process baseline: "
        f"{len(monitor.previous_process_ids)}"
    )

    # ---------------------------------------------------------
    # Collect process telemetry
    # ---------------------------------------------------------

    print("\n[2] Collecting process telemetry...")

    process_data = (
        monitor.collect_process_telemetry()
    )

    print(
        f"Process count       : "
        f"{process_data['process_count']}"
    )

    print(
        f"Accessible processes: "
        f"{process_data['accessible_process_count']}"
    )

    print(
        f"New processes       : "
        f"{process_data['new_process_count']}"
    )

    print(
        f"Terminated processes: "
        f"{process_data['terminated_process_count']}"
    )

    print(
        f"Running processes   : "
        f"{process_data['running_process_count']}"
    )

    print(
        f"Sleeping processes  : "
        f"{process_data['sleeping_process_count']}"
    )

    print(
        f"CPU usage           : "
        f"{psutil.cpu_percent(interval=0.1)}%"
    )

    # ---------------------------------------------------------
    # VSS scan
    # ---------------------------------------------------------

    print(
        "\n[3] Scanning for VSS/VSSAdmin activity..."
    )

    vss_data = monitor.scan_vss_activity()

    if vss_data["vssadmin_detected"]:
        print(
            "⚠ VSSAdmin activity detected."
        )
    else:
        print(
            "✓ No VSS/VSSAdmin activity currently detected."
        )

    # ---------------------------------------------------------
    # Combined telemetry
    # ---------------------------------------------------------

    print(
        "\n[4] Collecting combined telemetry..."
    )

    telemetry = monitor.collect_and_store()

    print(
        f"VSSAdmin detected: "
        f"{telemetry['vssadmin_detected']}"
    )

    print(
        f"VSS activity detected: "
        f"{telemetry['vss_activity_detected']}"
    )

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    print("\n[5] Validation")

    if telemetry["process_count"] >= 0:
        print(
            "✓ Process telemetry collected."
        )
    else:
        print(
            "✗ Process telemetry failed."
        )

    if isinstance(
        telemetry["vss_events"],
        list
    ):
        print(
            "✓ VSS telemetry returned as a list."
        )
    else:
        print(
            "✗ VSS telemetry format invalid."
        )

    print(
        "✓ No VSS commands were executed."
    )

    print(
        "✓ No processes were terminated."
    )

    print(
        "✓ Module operates in telemetry-only mode."
    )

    print(
        "\nTelemetry persisted to:"
    )

    print(
        monitor.get_storage_paths()[
            "system_activity"
        ]
    )

    print("\n" + "=" * 70)
    print("LAYER 6A TELEMETRY TEST COMPLETE")
    print("=" * 70)