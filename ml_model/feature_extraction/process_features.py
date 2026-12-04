"""
Process and system behavioral feature extraction for Layer 2.

This module collects safe runtime telemetry using psutil.

It does NOT:
- execute processes
- terminate processes
- modify processes
- inspect process memory
- make a ransomware prediction

It measures:
- current process population
- newly observed processes
- terminated processes
- running/sleeping process counts
- CPU usage
- memory usage

IMPORTANT
---------
Process activity is measured relative to an explicit baseline.

The first collection establishes the baseline and therefore reports:

    new_process_count = 0
    terminated_process_count = 0

Subsequent collections compare the current process set against
the previous process set.

This makes the process features suitable for Layer 2 behavioral
windows.
"""

from typing import Dict, Any, Set

import psutil


class ProcessFeatureExtractor:
    """
    Extract process and system-level behavioral features.

    The extractor maintains a process baseline between collections.
    """

    def __init__(self) -> None:
        """
        Initialize the process feature extractor.
        """

        self.previous_process_ids: Set[int] = set()

        self.baseline_initialized: bool = False

    # ============================================================
    # PROCESS ID COLLECTION
    # ============================================================

    def get_current_process_ids(self) -> Set[int]:
        """
        Return the currently running process IDs.

        Returns
        -------
        set[int]
            Set of currently active process IDs.
        """

        try:
            return set(psutil.pids())

        except (psutil.Error, OSError):
            return set()

    # ============================================================
    # BASELINE
    # ============================================================

    def initialize_baseline(self) -> None:
        """
        Establish the initial process baseline.

        The processes that already exist at this point are NOT
        considered newly created.

        This prevents the first collection from reporting every
        running process as a new process.
        """

        self.previous_process_ids = (
            self.get_current_process_ids()
        )

        self.baseline_initialized = True

    # ============================================================
    # PROCESS ACTIVITY
    # ============================================================

    def _calculate_process_changes(
        self,
        current_process_ids: Set[int],
    ) -> Dict[str, int]:
        """
        Calculate process creation and termination activity
        relative to the previous collection.

        Parameters
        ----------
        current_process_ids : set[int]
            Current process IDs.

        Returns
        -------
        dict
            New and terminated process counts.
        """

        # --------------------------------------------------------
        # First collection
        # --------------------------------------------------------

        if not self.baseline_initialized:

            self.previous_process_ids = (
                current_process_ids.copy()
            )

            self.baseline_initialized = True

            return {
                "new_process_count": 0,
                "terminated_process_count": 0,
            }

        # --------------------------------------------------------
        # Compare current process population with previous
        # --------------------------------------------------------

        new_processes = (
            current_process_ids
            - self.previous_process_ids
        )

        terminated_processes = (
            self.previous_process_ids
            - current_process_ids
        )

        # --------------------------------------------------------
        # Update baseline for next collection
        # --------------------------------------------------------

        self.previous_process_ids = (
            current_process_ids.copy()
        )

        return {
            "new_process_count": len(new_processes),
            "terminated_process_count": len(
                terminated_processes
            ),
        }

    # ============================================================
    # PROCESS STATES
    # ============================================================

    def _collect_process_states(self) -> Dict[str, int]:
        """
        Count accessible processes by state.

        Returns
        -------
        dict
            Process state counts.
        """

        accessible_processes = 0

        process_states: Dict[str, int] = {}

        try:

            for process in psutil.process_iter(
                ["pid", "name", "status"]
            ):

                try:

                    info = process.info

                    accessible_processes += 1

                    status = info.get("status")

                    if status:

                        process_states[status] = (
                            process_states.get(
                                status,
                                0
                            ) + 1
                        )

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                ):
                    continue

        except (
            psutil.Error,
            OSError,
        ):
            pass

        running_processes = process_states.get(
            psutil.STATUS_RUNNING,
            0
        )

        sleeping_processes = process_states.get(
            psutil.STATUS_SLEEPING,
            0
        )

        return {
            "accessible_process_count":
                accessible_processes,

            "running_process_count":
                running_processes,

            "sleeping_process_count":
                sleeping_processes,
        }

    # ============================================================
    # CPU
    # ============================================================

    def _get_cpu_usage(self) -> float:
        """
        Get current system CPU utilization.

        Returns
        -------
        float
            CPU usage percentage.
        """

        try:

            return float(
                psutil.cpu_percent(
                    interval=0.1
                )
            )

        except (
            psutil.Error,
            OSError,
        ):
            return 0.0

    # ============================================================
    # MEMORY
    # ============================================================

    def _get_memory_usage(self) -> Dict[str, Any]:
        """
        Get current system memory statistics.

        Returns
        -------
        dict
            Memory percentage, used bytes and available bytes.
        """

        try:

            memory = psutil.virtual_memory()

            return {
                "memory_usage_percent":
                    float(memory.percent),

                "memory_used_bytes":
                    int(memory.used),

                "memory_available_bytes":
                    int(memory.available),
            }

        except (
            psutil.Error,
            OSError,
        ):
            return {
                "memory_usage_percent": 0.0,
                "memory_used_bytes": 0,
                "memory_available_bytes": 0,
            }

    # ============================================================
    # MAIN FEATURE COLLECTION
    # ============================================================

    def collect_features(self) -> Dict[str, Any]:
        """
        Collect the current process/system behavioral features.

        Returns
        -------
        dict
            Process/system behavioral features.
        """

        # --------------------------------------------------------
        # Current process population
        # --------------------------------------------------------

        current_process_ids = (
            self.get_current_process_ids()
        )

        process_count = len(
            current_process_ids
        )

        # --------------------------------------------------------
        # Process creation/termination activity
        # --------------------------------------------------------

        process_changes = (
            self._calculate_process_changes(
                current_process_ids
            )
        )

        # --------------------------------------------------------
        # Process states
        # --------------------------------------------------------

        process_states = (
            self._collect_process_states()
        )

        # --------------------------------------------------------
        # CPU
        # --------------------------------------------------------

        cpu_usage_percent = (
            self._get_cpu_usage()
        )

        # --------------------------------------------------------
        # Memory
        # --------------------------------------------------------

        memory_features = (
            self._get_memory_usage()
        )

        # --------------------------------------------------------
        # Build Layer 2 process feature dictionary
        # --------------------------------------------------------

        features = {

            "process_count":
                process_count,

            "accessible_process_count":
                process_states[
                    "accessible_process_count"
                ],

            "new_process_count":
                process_changes[
                    "new_process_count"
                ],

            "terminated_process_count":
                process_changes[
                    "terminated_process_count"
                ],

            "running_process_count":
                process_states[
                    "running_process_count"
                ],

            "sleeping_process_count":
                process_states[
                    "sleeping_process_count"
                ],

            "cpu_usage_percent":
                cpu_usage_percent,

            "memory_usage_percent":
                memory_features[
                    "memory_usage_percent"
                ],

            "memory_used_bytes":
                memory_features[
                    "memory_used_bytes"
                ],

            "memory_available_bytes":
                memory_features[
                    "memory_available_bytes"
                ],
        }

        return features


# =================================================================
# CONVENIENCE FUNCTION
# =================================================================

def collect_process_features() -> Dict[str, Any]:
    """
    Collect one process/system feature snapshot.

    A baseline is established before collection, so the first
    snapshot reports zero process creation/termination activity.

    Returns
    -------
    dict
        Current process/system behavioral features.
    """

    extractor = ProcessFeatureExtractor()

    extractor.initialize_baseline()

    return extractor.collect_features()


# =================================================================
# TEST
# =================================================================

if __name__ == "__main__":

    import time

    print("=" * 70)
    print("PROCESS FEATURE EXTRACTION TEST")
    print("=" * 70)

    extractor = ProcessFeatureExtractor()

    # ------------------------------------------------------------
    # Establish baseline
    # ------------------------------------------------------------

    print("\n[1] Establishing process baseline...")

    extractor.initialize_baseline()

    print(
        "Baseline process count:",
        len(
            extractor.previous_process_ids
        )
    )

    print(
        "Baseline initialized:",
        extractor.baseline_initialized
    )

    # ------------------------------------------------------------
    # First collection
    # ------------------------------------------------------------

    print(
        "\n[2] Collecting first process snapshot..."
    )

    first_features = (
        extractor.collect_features()
    )

    print(
        "\n## FIRST PROCESS SNAPSHOT\n"
    )

    for name, value in first_features.items():

        print(
            f"{name:35}: {value}"
        )

    # ------------------------------------------------------------
    # Wait before second snapshot
    # ------------------------------------------------------------

    print(
        "\n[3] Waiting 2 seconds before "
        "second snapshot..."
    )

    time.sleep(2)

    # ------------------------------------------------------------
    # Second collection
    # ------------------------------------------------------------

    print(
        "\n[4] Collecting second process snapshot..."
    )

    second_features = (
        extractor.collect_features()
    )

    print(
        "\n## SECOND PROCESS SNAPSHOT\n"
    )

    for name, value in second_features.items():

        print(
            f"{name:35}: {value}"
        )

    # ------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------

    print(
        "\n[5] Validating baseline behavior..."
    )

    if first_features[
        "new_process_count"
    ] == 0:

        print(
            "✓ First snapshot correctly reports "
            "zero new processes."
        )

    else:

        print(
            "✗ First snapshot reported "
            "unexpected new processes."
        )

    if first_features[
        "terminated_process_count"
    ] == 0:

        print(
            "✓ First snapshot correctly reports "
            "zero terminated processes."
        )

    else:

        print(
            "✗ First snapshot reported "
            "unexpected terminated processes."
        )

    # ------------------------------------------------------------
    # Completion
    # ------------------------------------------------------------

    print("\n" + "=" * 70)
    print(
        "PROCESS FEATURE EXTRACTION TEST COMPLETE"
    )
    print("=" * 70)