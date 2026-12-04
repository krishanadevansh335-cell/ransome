"""
Layer 2 Source-Aware Behavioral Dataset Generator
===================================================

Generates a labeled 33-feature behavioral dataset using the real
Layer 2 runtime pipeline:

    Controlled Workload
            |
            v
       Watchdog Observer
            |
            v
      BehavioralWindow
            |
            v
       FeatureExtractor
            |
            v
        33 Features
            |
            v
       Dataset CSV

RAW CSV STRUCTURE
-----------------

    sample_id
    label
    scenario_name
    source
    + 33 Layer-2 runtime features

Total columns:

    4 metadata/target columns
    +
    33 runtime features
    =
    37 columns


IMPORTANT
---------

This script DOES NOT execute real ransomware.

Positive-class workloads are controlled simulations operating only
inside disposable temporary directories.

CashCat-inspired workloads reproduce only the documented rename-style
filesystem behavior.

Ransomsim3-inspired workloads reproduce only selected safe observable
filesystem behaviors such as:

    - file transformation
    - file replacement/deletion patterns
    - ransom-note-like file creation

This script DOES NOT execute:

    - CashCat executables
    - Ransomsim3 executables
    - shadow-copy deletion
    - process killing
    - real-user-file encryption
    - malware


DATASET TARGET
--------------

Internal controlled:
    13 scenarios × 15 samples = 195

CashCat-inspired:
    2 scenarios × 40 samples = 80

Ransomsim3-inspired:
    3 scenarios × 28 samples = 84

Total:
    359 samples
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from ml_model.feature_extraction.feature_schema import (
    FEATURE_COUNT,
    FEATURE_NAMES,
    validate_feature_vector,
)

from ml_model.monitoring.behavioral_window import (
    BehavioralWindow,
)


# =================================================================
# CONFIGURATION
# =================================================================

DEFAULT_OUTPUT = (
    Path(__file__).resolve().parent
    / "processed"
    / "X_train_33.csv"
)

DEFAULT_WINDOW_SECONDS = 30.0

DEFAULT_SEED = 20260815


# ================================================================
# SOURCE-SPECIFIC SAMPLE COUNTS
# ================================================================

DEFAULT_SOURCE_SAMPLE_COUNTS: Dict[str, int] = {
    "internal_controlled": 15,
    "cashcat_inspired": 40,
    "ransomsim3_inspired": 28,
}


# =================================================================
# TYPES
# =================================================================

WorkloadFunction = Callable[
    [Path, random.Random],
    None,
]

ScenarioDefinition = Tuple[
    WorkloadFunction,
    str,
]


# =================================================================
# RANDOM HELPERS
# =================================================================

def random_binary_data(
    rng: random.Random,
    size: int,
) -> bytes:
    """
    Generate deterministic pseudo-random bytes for disposable files.
    """

    if size < 0:
        raise ValueError(
            "size must not be negative."
        )

    return bytes(
        rng.randrange(
            0,
            256,
        )
        for _ in range(size)
    )


def random_text(
    rng: random.Random,
    length: int,
) -> str:
    """
    Generate deterministic pseudo-random text.
    """

    if length < 0:
        raise ValueError(
            "length must not be negative."
        )

    alphabet = (
        "abcdefghijklmnopqrstuvwxyz "
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ "
        "0123456789 .,!?-_"
    )

    return "".join(
        rng.choice(alphabet)
        for _ in range(length)
    )


# =================================================================
# WATCHDOG HANDLER
# =================================================================

class DatasetWatchdogHandler(
    FileSystemEventHandler
):
    """
    Converts real Watchdog filesystem events into Layer 2 events.
    """

    def __init__(
        self,
        behavioral_window: BehavioralWindow,
    ) -> None:

        super().__init__()

        self.behavioral_window = (
            behavioral_window
        )

        self.events_forwarded = 0

    # -------------------------------------------------------------
    # CREATED
    # -------------------------------------------------------------

    def on_created(self, event) -> None:

        if event.is_directory:
            return

        self._dispatch(
            event_type="CREATED",
            file_path=event.src_path,
        )

    # -------------------------------------------------------------
    # MODIFIED
    # -------------------------------------------------------------

    def on_modified(self, event) -> None:

        if event.is_directory:
            return

        self._dispatch(
            event_type="MODIFIED",
            file_path=event.src_path,
        )

    # -------------------------------------------------------------
    # DELETED
    # -------------------------------------------------------------

    def on_deleted(self, event) -> None:

        if event.is_directory:
            return

        self._dispatch(
            event_type="DELETED",
            file_path=event.src_path,
        )

    # -------------------------------------------------------------
    # MOVED / RENAMED
    # -------------------------------------------------------------

    def on_moved(self, event) -> None:

        if event.is_directory:
            return

        self._dispatch(
            event_type="MOVED",
            file_path=event.dest_path,
        )

    # -------------------------------------------------------------
    # COMMON DISPATCH
    # -------------------------------------------------------------

    def _dispatch(
        self,
        event_type: str,
        file_path: str,
    ) -> None:

        if not self.behavioral_window.is_active:
            return

        try:

            self.behavioral_window.add_event(
                event_type=event_type,
                file_path=file_path,
                timestamp=time.time(),
            )

            self.events_forwarded += 1

        except RuntimeError:
            # The window may expire between the active-state check
            # and the add_event() call.
            pass


# =================================================================
# BENIGN WORKLOADS
# =================================================================

def workload_idle_baseline(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Benign idle baseline.

    No intentional filesystem activity.
    """

    del directory

    time.sleep(
        rng.uniform(
            1.5,
            3.0,
        )
    )


def workload_normal_document_editing(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates ordinary document creation and editing.
    """

    file_count = rng.randint(
        5,
        20,
    )

    edit_probability = rng.uniform(
        0.60,
        1.00,
    )

    for index in range(file_count):

        path = (
            directory
            / f"document_{index:03d}.txt"
        )

        path.write_text(
            random_text(
                rng,
                rng.randint(
                    80,
                    500,
                ),
            ),
            encoding="utf-8",
        )

        time.sleep(
            rng.uniform(
                0.03,
                0.15,
            )
        )

        if rng.random() <= edit_probability:

            edit_count = rng.randint(
                1,
                3,
            )

            for _ in range(edit_count):

                with path.open(
                    "a",
                    encoding="utf-8",
                ) as file:

                    file.write(
                        "\n"
                        + random_text(
                            rng,
                            rng.randint(
                                40,
                                200,
                            ),
                        )
                    )

                time.sleep(
                    rng.uniform(
                        0.03,
                        0.20,
                    )
                )


def workload_software_development(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates software-development/build-like filesystem activity.
    """

    source_dir = directory / "src"
    build_dir = directory / "build"

    source_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    build_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    module_count = rng.randint(
        10,
        35,
    )

    for index in range(module_count):

        source_path = (
            source_dir
            / f"module_{index:03d}.py"
        )

        source_path.write_text(
            (
                f"# Controlled module {index}\n"
                "def function():\n"
                f"    return {index}\n"
            ),
            encoding="utf-8",
        )

        time.sleep(
            rng.uniform(
                0.01,
                0.08,
            )
        )

        if rng.random() < 0.80:

            output_path = (
                build_dir
                / f"module_{index:03d}.obj"
            )

            output_path.write_bytes(
                random_binary_data(
                    rng,
                    rng.randint(
                        256,
                        2048,
                    ),
                )
            )

            time.sleep(
                rng.uniform(
                    0.01,
                    0.08,
                )
            )


def workload_file_extraction(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates benign bulk extraction/copy activity.
    """

    source_dir = (
        directory
        / "archive_source"
    )

    extracted_dir = (
        directory
        / "extracted"
    )

    source_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    extracted_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    file_count = rng.randint(
        15,
        60,
    )

    for index in range(file_count):

        source_path = (
            source_dir
            / f"archive_file_{index:03d}.dat"
        )

        source_path.write_bytes(
            random_binary_data(
                rng,
                rng.randint(
                    512,
                    12000,
                ),
            )
        )

        time.sleep(
            rng.uniform(
                0.01,
                0.05,
            )
        )

    for index in range(file_count):

        source_path = (
            source_dir
            / f"archive_file_{index:03d}.dat"
        )

        target_path = (
            extracted_dir
            / f"extracted_{index:03d}.dat"
        )

        target_path.write_bytes(
            source_path.read_bytes()
        )

        time.sleep(
            rng.uniform(
                0.01,
                0.05,
            )
        )


def workload_routine_cleanup(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates benign creation and cleanup of temporary files.
    """

    file_count = rng.randint(
        10,
        60,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"temporary_{index:03d}.tmp"
        )

        path.write_bytes(
            random_binary_data(
                rng,
                rng.randint(
                    50,
                    600,
                ),
            )
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.01,
                0.06,
            )
        )

    time.sleep(
        rng.uniform(
            0.10,
            0.50,
        )
    )

    rng.shuffle(
        files
    )

    for path in files:

        if not path.exists():
            continue

        path.unlink()

        time.sleep(
            rng.uniform(
                0.01,
                0.06,
            )
        )


def workload_bulk_file_copy(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates normal bulk file copying/backup activity.
    """

    source_dir = directory / "source"
    target_dir = directory / "backup"

    source_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    target_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    file_count = rng.randint(
        20,
        80,
    )

    files: List[Path] = []

    for index in range(file_count):

        source = (
            source_dir
            / f"backup_source_{index:03d}.bin"
        )

        source.write_bytes(
            random_binary_data(
                rng,
                rng.randint(
                    256,
                    5000,
                ),
            )
        )

        files.append(source)

        time.sleep(
            rng.uniform(
                0.005,
                0.04,
            )
        )

    for source in files:

        destination = (
            target_dir
            / source.name
        )

        destination.write_bytes(
            source.read_bytes()
        )

        time.sleep(
            rng.uniform(
                0.005,
                0.04,
            )
        )


def workload_archive_creation(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates benign archive/build-output generation.
    """

    file_count = rng.randint(
        10,
        35,
    )

    staging_dir = (
        directory
        / "staging"
    )

    staging_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    total_bytes = bytearray()

    for index in range(file_count):

        path = (
            staging_dir
            / f"source_{index:03d}.txt"
        )

        content = (
            random_text(
                rng,
                rng.randint(
                    100,
                    1000,
                ),
            )
            .encode("utf-8")
        )

        path.write_bytes(
            content
        )

        total_bytes.extend(
            content
        )

        time.sleep(
            rng.uniform(
                0.01,
                0.05,
            )
        )

    archive = (
        directory
        / "project_archive.bin"
    )

    archive.write_bytes(
        bytes(total_bytes)
    )


def workload_normal_file_organization(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Simulates normal user file organization.
    """

    incoming = directory / "incoming"
    documents = directory / "documents"
    media = directory / "media"

    incoming.mkdir(
        parents=True,
        exist_ok=True,
    )

    documents.mkdir(
        parents=True,
        exist_ok=True,
    )

    media.mkdir(
        parents=True,
        exist_ok=True,
    )

    extensions = [
        ".txt",
        ".md",
        ".log",
        ".dat",
    ]

    file_count = rng.randint(
        15,
        50,
    )

    files: List[Path] = []

    for index in range(file_count):

        extension = rng.choice(
            extensions
        )

        path = (
            incoming
            / f"item_{index:03d}{extension}"
        )

        path.write_text(
            random_text(
                rng,
                rng.randint(
                    50,
                    400,
                ),
            ),
            encoding="utf-8",
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.01,
                0.05,
            )
        )

    rng.shuffle(
        files
    )

    for index, path in enumerate(files):

        if not path.exists():
            continue

        destination_dir = (
            documents
            if index % 2 == 0
            else media
        )

        destination = (
            destination_dir
            / path.name
        )

        try:

            path.rename(
                destination
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.01,
                0.05,
            )
        )


# =================================================================
# INTERNAL CONTROLLED RANSOMWARE-LIKE WORKLOADS
# =================================================================

def workload_mass_entropy_transformation(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Controlled high-entropy transformation simulation.
    """

    file_count = rng.randint(
        30,
        120,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"victim_{index:04d}.txt"
        )

        path.write_bytes(
            b"A"
            * rng.randint(
                2048,
                12000,
            )
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.005,
                0.035,
            )
        )

    rng.shuffle(
        files
    )

    for path in files:

        try:

            size = path.stat().st_size

            path.write_bytes(
                os.urandom(size)
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.002,
                0.025,
            )
        )


def workload_mass_extension_rename(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Controlled bulk extension-rename simulation.
    """

    file_count = rng.randint(
        40,
        180,
    )

    original_extensions = [
        ".txt",
        ".docx",
        ".jpg",
        ".pdf",
        ".csv",
    ]

    target_extensions = [
        ".locked",
        ".enc",
        ".crypto",
    ]

    files: List[Path] = []

    for index in range(file_count):

        extension = rng.choice(
            original_extensions
        )

        path = (
            directory
            / f"document_{index:04d}{extension}"
        )

        path.write_bytes(
            random_binary_data(
                rng,
                rng.randint(
                    200,
                    5000,
                ),
            )
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.003,
                0.025,
            )
        )

    rng.shuffle(
        files
    )

    for index, path in enumerate(files):

        target_extension = (
            target_extensions[
                index
                % len(target_extensions)
            ]
        )

        target = (
            directory
            / f"transformed_{index:04d}"
            f"{target_extension}"
        )

        try:

            path.rename(
                target
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.002,
                0.02,
            )
        )


def workload_destructive_wipe(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Controlled disposable-file deletion simulation.
    """

    file_count = rng.randint(
        40,
        180,
    )

    extensions = [
        ".dat",
        ".tmp",
        ".txt",
        ".log",
    ]

    files: List[Path] = []

    for index in range(file_count):

        extension = rng.choice(
            extensions
        )

        path = (
            directory
            / f"temporary_{index:04d}{extension}"
        )

        path.write_bytes(
            random_binary_data(
                rng,
                rng.randint(
                    200,
                    3000,
                ),
            )
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.003,
                0.025,
            )
        )

    rng.shuffle(
        files
    )

    for path in files:

        try:

            path.unlink()

        except FileNotFoundError:
            pass

        time.sleep(
            rng.uniform(
                0.002,
                0.02,
            )
        )

    note = (
        directory
        / "SIMULATION_NOTE.txt"
    )

    note.write_text(
        (
            "CONTROLLED RANSOMWARE-LIKE SIMULATION.\n"
            "No real ransomware was executed.\n"
        ),
        encoding="utf-8",
    )


def workload_burst_creation(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Controlled rapid file-creation burst.
    """

    file_count = rng.randint(
        80,
        300,
    )

    extensions = [
        ".tmp",
        ".bin",
        ".dat",
        ".log",
    ]

    for index in range(file_count):

        extension = rng.choice(
            extensions
        )

        path = (
            directory
            / f"payload_{index:05d}{extension}"
        )

        path.write_bytes(
            os.urandom(
                rng.randint(
                    128,
                    2048,
                )
            )
        )

        time.sleep(
            rng.uniform(
                0.001,
                0.012,
            )
        )


def workload_mixed_modification_burst(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Controlled mixed filesystem behavior:

        creation
        modification
        rename
        deletion
    """

    file_count = rng.randint(
        40,
        120,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"mixed_{index:04d}.txt"
        )

        path.write_bytes(
            b"A"
            * rng.randint(
                500,
                5000,
            )
        )

        files.append(path)

    # -------------------------------------------------------------
    # Modification
    # -------------------------------------------------------------

    modification_count = rng.randint(
        max(
            1,
            file_count // 3,
        ),
        file_count,
    )

    for path in rng.sample(
        files,
        modification_count,
    ):

        try:

            path.write_bytes(
                os.urandom(
                    path.stat().st_size
                )
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.003,
                0.02,
            )
        )

    # -------------------------------------------------------------
    # Rename
    # -------------------------------------------------------------

    remaining = [
        path
        for path in directory.iterdir()
        if path.is_file()
    ]

    if remaining:

        rename_count = rng.randint(
            1,
            max(
                1,
                len(remaining) // 2,
            ),
        )

        for index, path in enumerate(
            rng.sample(
                remaining,
                min(
                    rename_count,
                    len(remaining),
                ),
            )
        ):

            target = (
                directory
                / f"mixed_{index:04d}.locked"
            )

            try:

                path.rename(
                    target
                )

            except OSError:
                continue

            time.sleep(
                rng.uniform(
                    0.003,
                    0.02,
                )
            )

    # -------------------------------------------------------------
    # Deletion
    # -------------------------------------------------------------

    remaining = [
        path
        for path in directory.iterdir()
        if path.is_file()
    ]

    rng.shuffle(
        remaining
    )

    if remaining:

        delete_count = min(
            len(remaining),
            rng.randint(
                10,
                max(
                    10,
                    file_count // 2,
                ),
            ),
        )

        for path in remaining[
            :delete_count
        ]:

            try:

                path.unlink()

            except OSError:
                pass


# =================================================================
# CASHCAT-INSPIRED SAFE WORKLOADS
# =================================================================

def workload_cashcat_rename_light(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    CashCat-inspired safe bulk-rename behavior.
    """

    file_count = rng.randint(
        25,
        80,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"cashcat_{index:04d}.txt"
        )

        path.write_text(
            random_text(
                rng,
                rng.randint(
                    100,
                    500,
                ),
            ),
            encoding="utf-8",
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.005,
                0.03,
            )
        )

    rng.shuffle(
        files
    )

    target_extensions = [
        ".locked",
        ".cashcat",
    ]

    for index, path in enumerate(files):

        target = (
            directory
            / f"cashcat_{index:04d}"
            f"{rng.choice(target_extensions)}"
        )

        try:

            path.rename(
                target
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.002,
                0.02,
            )
        )


def workload_cashcat_rename_heavy(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    High-volume CashCat-inspired bulk rename behavior.
    """

    file_count = rng.randint(
        100,
        300,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"document_{index:05d}.txt"
        )

        path.write_text(
            random_text(
                rng,
                rng.randint(
                    50,
                    400,
                ),
            ),
            encoding="utf-8",
        )

        files.append(path)

    rng.shuffle(
        files
    )

    extensions = [
        ".locked",
        ".encrypted",
        ".cashcat",
    ]

    for index, path in enumerate(files):

        target = (
            directory
            / f"document_{index:05d}"
            f"{rng.choice(extensions)}"
        )

        try:

            path.rename(
                target
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.001,
                0.015,
            )
        )


# =================================================================
# RANSOMSIM3-INSPIRED SAFE WORKLOADS
# =================================================================

def workload_ransomsim_file_transform(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Ransomsim3-inspired safe file transformation.

    Disposable low-entropy files are overwritten with random bytes.
    """

    file_count = rng.randint(
        30,
        100,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"ransomsim_{index:04d}.txt"
        )

        size = rng.randint(
            1024,
            8000,
        )

        path.write_bytes(
            b"A" * size
        )

        files.append(path)

        time.sleep(
            rng.uniform(
                0.005,
                0.025,
            )
        )

    rng.shuffle(
        files
    )

    for path in files:

        try:

            size = path.stat().st_size

            path.write_bytes(
                os.urandom(size)
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.002,
                0.02,
            )
        )


def workload_ransomsim_transform_delete(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Ransomsim3-inspired safe transform-and-replace behavior.

    Creates a transformed disposable file and removes its original.
    """

    file_count = rng.randint(
        40,
        140,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"target_{index:04d}.dat"
        )

        path.write_bytes(
            b"A"
            * rng.randint(
                1000,
                6000,
            )
        )

        files.append(path)

    rng.shuffle(
        files
    )

    for index, path in enumerate(files):

        if not path.exists():
            continue

        try:

            size = path.stat().st_size

            transformed = (
                directory
                / f"target_{index:04d}.crypt"
            )

            transformed.write_bytes(
                os.urandom(size)
            )

            path.unlink()

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.002,
                0.02,
            )
        )


def workload_ransomsim_ransom_note_burst(
    directory: Path,
    rng: random.Random,
) -> None:
    """
    Ransomsim3-inspired safe mass transformation followed by
    harmless test-note creation.
    """

    file_count = rng.randint(
        40,
        150,
    )

    files: List[Path] = []

    for index in range(file_count):

        path = (
            directory
            / f"victim_{index:04d}.txt"
        )

        path.write_bytes(
            b"A"
            * rng.randint(
                500,
                4000,
            )
        )

        files.append(path)

    rng.shuffle(
        files
    )

    for path in files:

        try:

            size = path.stat().st_size

            path.write_bytes(
                os.urandom(size)
            )

        except OSError:
            continue

        time.sleep(
            rng.uniform(
                0.002,
                0.015,
            )
        )

    note = (
        directory
        / "RANSOMSIM_TEST_NOTE.txt"
    )

    note.write_text(
        (
            "CONTROLLED RANSOMSIM-INSPIRED TEST.\n"
            "This is not a real ransom note.\n"
            "No real ransomware was executed.\n"
        ),
        encoding="utf-8",
    )


# =================================================================
# SCENARIO REGISTRY
# =================================================================

BENIGN_SCENARIOS: Dict[
    str,
    ScenarioDefinition,
] = {

    "idle_baseline": (
        workload_idle_baseline,
        "internal_controlled",
    ),

    "normal_document_editing": (
        workload_normal_document_editing,
        "internal_controlled",
    ),

    "software_development": (
        workload_software_development,
        "internal_controlled",
    ),

    "file_extraction": (
        workload_file_extraction,
        "internal_controlled",
    ),

    "routine_cleanup": (
        workload_routine_cleanup,
        "internal_controlled",
    ),

    "bulk_file_copy": (
        workload_bulk_file_copy,
        "internal_controlled",
    ),

    "archive_creation": (
        workload_archive_creation,
        "internal_controlled",
    ),

    "normal_file_organization": (
        workload_normal_file_organization,
        "internal_controlled",
    ),
}


RANSOMWARE_LIKE_SCENARIOS: Dict[
    str,
    ScenarioDefinition,
] = {

    # -------------------------------------------------------------
    # Internal controlled
    # -------------------------------------------------------------

    "mass_entropy_transformation": (
        workload_mass_entropy_transformation,
        "internal_controlled",
    ),

    "mass_extension_rename": (
        workload_mass_extension_rename,
        "internal_controlled",
    ),

    "destructive_wipe": (
        workload_destructive_wipe,
        "internal_controlled",
    ),

    "burst_creation": (
        workload_burst_creation,
        "internal_controlled",
    ),

    "mixed_modification_burst": (
        workload_mixed_modification_burst,
        "internal_controlled",
    ),

    # -------------------------------------------------------------
    # CashCat-inspired
    # -------------------------------------------------------------

    "cashcat_rename_light": (
        workload_cashcat_rename_light,
        "cashcat_inspired",
    ),

    "cashcat_rename_heavy": (
        workload_cashcat_rename_heavy,
        "cashcat_inspired",
    ),

    # -------------------------------------------------------------
    # Ransomsim3-inspired
    # -------------------------------------------------------------

    "ransomsim_file_transform": (
        workload_ransomsim_file_transform,
        "ransomsim3_inspired",
    ),

    "ransomsim_transform_delete": (
        workload_ransomsim_transform_delete,
        "ransomsim3_inspired",
    ),

    "ransomsim_ransom_note_burst": (
        workload_ransomsim_ransom_note_burst,
        "ransomsim3_inspired",
    ),
}


# =================================================================
# DATASET COLLECTOR
# =================================================================

class DatasetCollector:
    """
    Collects independent Layer 2 behavioral samples.
    """

    def __init__(
        self,
        output_csv: str | Path,
        rng: random.Random,
        reset: bool = False,
    ) -> None:

        self.output_csv = Path(
            output_csv
        )

        self.output_csv.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.rng = rng

        if reset and self.output_csv.exists():

            self.output_csv.unlink()

        self._initialize_csv()

    # -------------------------------------------------------------
    # INITIALIZE CSV
    # -------------------------------------------------------------

    def _initialize_csv(self) -> None:

        if self.output_csv.exists():
            return

        header = [
            "sample_id",
            "label",
            "scenario_name",
            "source",
        ] + list(
            FEATURE_NAMES
        )

        with self.output_csv.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as file:

            writer = csv.writer(file)

            writer.writerow(
                header
            )

    # -------------------------------------------------------------
    # EXISTING IDS
    # -------------------------------------------------------------

    def _existing_sample_ids(
        self,
    ) -> set[str]:

        if not self.output_csv.exists():
            return set()

        ids: set[str] = set()

        with self.output_csv.open(
            "r",
            newline="",
            encoding="utf-8",
        ) as file:

            reader = csv.DictReader(
                file
            )

            for row in reader:

                sample_id = row.get(
                    "sample_id"
                )

                if sample_id:
                    ids.add(
                        sample_id
                    )

        return ids

    # -------------------------------------------------------------
    # WRITE SAMPLE
    # -------------------------------------------------------------

    def _write_sample(
        self,
        sample_id: str,
        label: int,
        scenario_name: str,
        source: str,
        vector: List[Any],
    ) -> None:

        if len(vector) != FEATURE_COUNT:

            raise ValueError(
                f"Expected {FEATURE_COUNT} features, "
                f"received {len(vector)}."
            )

        validate_feature_vector(
            vector
        )

        if not scenario_name.strip():

            raise ValueError(
                "scenario_name cannot be empty."
            )

        if not source.strip():

            raise ValueError(
                "source cannot be empty."
            )

        existing_ids = (
            self._existing_sample_ids()
        )

        if sample_id in existing_ids:

            raise ValueError(
                f"Duplicate sample_id detected: "
                f"{sample_id}"
            )

        row = [
            sample_id,
            int(label),
            scenario_name,
            source,
        ] + list(vector)

        with self.output_csv.open(
            "a",
            newline="",
            encoding="utf-8",
        ) as file:

            writer = csv.writer(file)

            writer.writerow(
                row
            )

    # -------------------------------------------------------------
    # COLLECT ONE SAMPLE
    # -------------------------------------------------------------

    def collect_sample(
        self,
        sample_id: str,
        label: int,
        scenario_name: str,
        source: str,
        workload_fn: WorkloadFunction,
        duration_seconds: float,
    ) -> Dict[str, Any]:

        if label not in (
            0,
            1,
        ):

            raise ValueError(
                "label must be 0 or 1."
            )

        if duration_seconds <= 0:

            raise ValueError(
                "duration_seconds must be "
                "greater than zero."
            )

        temp_directory = Path(
            tempfile.mkdtemp(
                prefix="layer2_dataset_"
            )
        )

        observer: Optional[
            Observer
        ] = None

        try:

            print()
            print("=" * 70)

            print(
                f"SAMPLE {sample_id}"
            )

            print("=" * 70)

            print(
                f"Label     : {label}"
            )

            print(
                f"Scenario  : {scenario_name}"
            )

            print(
                f"Source    : {source}"
            )

            print(
                f"Workspace : {temp_directory}"
            )

            # -----------------------------------------------------
            # Fresh BehavioralWindow
            # -----------------------------------------------------

            window = BehavioralWindow(
                duration_seconds=
                duration_seconds
            )

            # -----------------------------------------------------
            # Fresh Watchdog observer
            # -----------------------------------------------------

            handler = (
                DatasetWatchdogHandler(
                    behavioral_window=window
                )
            )

            observer = Observer()

            observer.schedule(
                handler,
                str(temp_directory),
                recursive=True,
            )

            # -----------------------------------------------------
            # Start Layer 2
            # -----------------------------------------------------

            window.start()

            observer.start()

            print(
                "[OK] Layer 2 behavioral window started."
            )

            print(
                "[OK] Watchdog observer started."
            )

            # Let Watchdog initialize.

            time.sleep(
                0.25
            )

            # -----------------------------------------------------
            # Execute workload
            # -----------------------------------------------------

            print(
                "[RUN] Executing controlled workload..."
            )

            workload_fn(
                temp_directory,
                self.rng,
            )

            print(
                "[OK] Workload completed."
            )

            # -----------------------------------------------------
            # Complete full behavioral window
            # -----------------------------------------------------

            while not window.is_expired():

                remaining = (
                    window.remaining_seconds()
                )

                print(
                    f"\rRemaining: "
                    f"{remaining:5.2f}s",
                    end="",
                    flush=True,
                )

                time.sleep(
                    0.25
                )

            print()

            # -----------------------------------------------------
            # Stop Watchdog
            # -----------------------------------------------------

            observer.stop()

            observer.join(
                timeout=5
            )

            print(
                "[OK] Watchdog observer stopped."
            )

            observer = None

            # -----------------------------------------------------
            # Finalize Layer 2
            # -----------------------------------------------------

            result = (
                window.finalize()
            )

            vector = result[
                "vector"
            ]

            features = result[
                "features"
            ]

            # -----------------------------------------------------
            # Validate vector
            # -----------------------------------------------------

            if len(vector) != FEATURE_COUNT:

                raise ValueError(
                    "Invalid feature vector length: "
                    f"{len(vector)}"
                )

            validate_feature_vector(
                vector
            )

            if set(
                features.keys()
            ) != set(
                FEATURE_NAMES
            ):

                raise ValueError(
                    "Feature dictionary does not match "
                    "FEATURE_NAMES."
                )

            # -----------------------------------------------------
            # Save
            # -----------------------------------------------------

            self._write_sample(
                sample_id=sample_id,
                label=label,
                scenario_name=scenario_name,
                source=source,
                vector=vector,
            )

            print(
                "[OK] 33-feature sample written."
            )

            print(
                f"Events observed: "
                f"{result['events_observed']}"
            )

            return {
                "sample_id": sample_id,
                "label": label,
                "scenario_name": scenario_name,
                "source": source,
                "vector": vector,
                "features": features,
                "events_observed":
                    result[
                        "events_observed"
                    ],
            }

        finally:

            # -----------------------------------------------------
            # Safety stop Watchdog
            # -----------------------------------------------------

            if observer is not None:

                try:

                    observer.stop()

                    observer.join(
                        timeout=5
                    )

                except Exception:
                    pass

            # -----------------------------------------------------
            # Remove temporary workspace
            # -----------------------------------------------------

            if temp_directory.exists():

                shutil.rmtree(
                    temp_directory,
                    ignore_errors=True,
                )

                print(
                    "[CLEANUP] Temporary workspace removed."
                )


# =================================================================
# DATASET GENERATION
# =================================================================

def generate_dataset(
    duration_seconds: float,
    output_csv: str | Path,
    seed: int,
    reset: bool,
    source_sample_counts: Dict[str, int],
) -> None:

    rng = random.Random(
        seed
    )

    collector = DatasetCollector(
        output_csv=output_csv,
        rng=rng,
        reset=reset,
    )

    # -------------------------------------------------------------
    # Validate source counts
    # -------------------------------------------------------------

    required_sources = {
        "internal_controlled",
        "cashcat_inspired",
        "ransomsim3_inspired",
    }

    missing_sources = (
        required_sources
        - set(source_sample_counts)
    )

    if missing_sources:

        raise ValueError(
            "Missing source-specific sample counts: "
            f"{sorted(missing_sources)}"
        )

    for source, count in (
        source_sample_counts.items()
    ):

        if count <= 0:

            raise ValueError(
                f"Sample count for '{source}' "
                "must be greater than zero."
            )

    # -------------------------------------------------------------
    # Calculate totals
    # -------------------------------------------------------------

    benign_total = 0
    ransomware_total = 0

    scenario_total = 0

    for (
        scenario_name,
        (
            workload_fn,
            source,
        ),
    ) in BENIGN_SCENARIOS.items():

        del scenario_name
        del workload_fn

        count = source_sample_counts[
            source
        ]

        benign_total += count
        scenario_total += count

    for (
        scenario_name,
        (
            workload_fn,
            source,
        ),
    ) in RANSOMWARE_LIKE_SCENARIOS.items():

        del scenario_name
        del workload_fn

        count = source_sample_counts[
            source
        ]

        ransomware_total += count
        scenario_total += count

    total = (
        benign_total
        + ransomware_total
    )

    # -------------------------------------------------------------
    # Print plan
    # -------------------------------------------------------------

    print()
    print("=" * 70)
    print(
        "LAYER 2 — 359-SAMPLE "
        "SOURCE-AWARE DATASET GENERATOR"
    )
    print("=" * 70)

    print(
        f"Seed: {seed}"
    )

    print(
        f"Behavioral window: "
        f"{duration_seconds}s"
    )

    print()

    print(
        "SOURCE SAMPLE COUNTS"
    )

    for source, count in (
        source_sample_counts.items()
    ):

        print(
            f"  {source}: "
            f"{count} per scenario"
        )

    print()

    print(
        f"Benign scenarios: "
        f"{len(BENIGN_SCENARIOS)}"
    )

    print(
        f"Ransomware-like scenarios: "
        f"{len(RANSOMWARE_LIKE_SCENARIOS)}"
    )

    print(
        f"Total scenarios: "
        f"{len(BENIGN_SCENARIOS) + len(RANSOMWARE_LIKE_SCENARIOS)}"
    )

    print()

    print(
        f"Benign samples planned: "
        f"{benign_total}"
    )

    print(
        f"Ransomware-like samples planned: "
        f"{ransomware_total}"
    )

    print(
        f"Total samples planned: "
        f"{total}"
    )

    print(
        f"Output: {output_csv}"
    )

    print("=" * 70)

    # -------------------------------------------------------------
    # Ensure target really is the expected 359 samples
    # under defaults.
    # -------------------------------------------------------------

    if (
        source_sample_counts
        == DEFAULT_SOURCE_SAMPLE_COUNTS
    ):

        if total != 359:

            raise RuntimeError(
                "Internal configuration error: "
                "default dataset should contain "
                f"359 samples, calculated {total}."
            )

    # -------------------------------------------------------------
    # BENIGN DATA
    # -------------------------------------------------------------

    benign_counter = 1

    for (
        scenario_name,
        (
            workload_fn,
            source,
        ),
    ) in BENIGN_SCENARIOS.items():

        sample_count = (
            source_sample_counts[
                source
            ]
        )

        print()
        print(
            "-" * 70
        )

        print(
            f"BENIGN SCENARIO: "
            f"{scenario_name}"
        )

        print(
            f"Source: {source}"
        )

        print(
            f"Samples: {sample_count}"
        )

        print(
            "-" * 70
        )

        for _ in range(
            sample_count
        ):

            sample_id = (
                f"B{benign_counter:05d}"
            )

            collector.collect_sample(
                sample_id=sample_id,
                label=0,
                scenario_name=scenario_name,
                source=source,
                workload_fn=workload_fn,
                duration_seconds=
                    duration_seconds,
            )

            benign_counter += 1

    # -------------------------------------------------------------
    # RANSOMWARE-LIKE DATA
    # -------------------------------------------------------------

    ransomware_counter = 1

    for (
        scenario_name,
        (
            workload_fn,
            source,
        ),
    ) in RANSOMWARE_LIKE_SCENARIOS.items():

        sample_count = (
            source_sample_counts[
                source
            ]
        )

        print()
        print(
            "-" * 70
        )

        print(
            f"RANSOMWARE-LIKE SCENARIO: "
            f"{scenario_name}"
        )

        print(
            f"Source: {source}"
        )

        print(
            f"Samples: {sample_count}"
        )

        print(
            "-" * 70
        )

        for _ in range(
            sample_count
        ):

            sample_id = (
                f"R{ransomware_counter:05d}"
            )

            collector.collect_sample(
                sample_id=sample_id,
                label=1,
                scenario_name=scenario_name,
                source=source,
                workload_fn=workload_fn,
                duration_seconds=
                    duration_seconds,
            )

            ransomware_counter += 1

    # -------------------------------------------------------------
    # COMPLETE
    # -------------------------------------------------------------

    print()
    print("=" * 70)
    print(
        "DATASET COLLECTION COMPLETE"
    )
    print("=" * 70)

    print(
        f"Output dataset: "
        f"{output_csv}"
    )

    print()

    print(
        "EXPECTED SOURCE DISTRIBUTION"
    )

    print(
        f"  internal_controlled "
        f"→ 13 scenarios × 15 = 195"
    )

    print(
        f"  cashcat_inspired "
        f"→ 2 scenarios × 40 = 80"
    )

    print(
        f"  ransomsim3_inspired "
        f"→ 3 scenarios × 28 = 84"
    )

    print(
        f"  TOTAL = 359"
    )

    print()
    print(
        "IMPORTANT:"
    )

    print(
        "Label 1 represents controlled "
        "ransomware-like behavioral simulations."
    )

    print(
        "CashCat and Ransomsim3 executables "
        "were NOT executed."
    )

    print(
        "No real ransomware was executed."
    )

    print(
        "No real user files were accessed."
    )

    print("=" * 70)


# =================================================================
# CLI
# =================================================================

def main() -> None:

    parser = argparse.ArgumentParser(
        description=(
            "Generate a source-aware Layer 2 "
            "33-feature behavioral dataset."
        )
    )

    parser.add_argument(
        "--window-seconds",
        type=float,
        default=DEFAULT_WINDOW_SECONDS,
        help=(
            "Behavioral window duration. "
            f"Default: {DEFAULT_WINDOW_SECONDS}"
        ),
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Output CSV path.",
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=(
            f"Random seed. "
            f"Default: {DEFAULT_SEED}"
        ),
    )

    parser.add_argument(
        "--internal-samples-per-scenario",
        type=int,
        default=15,
        help=(
            "Samples per internal-controlled scenario. "
            "Default: 15"
        ),
    )

    parser.add_argument(
        "--cashcat-samples-per-scenario",
        type=int,
        default=40,
        help=(
            "Samples per CashCat-inspired scenario. "
            "Default: 40"
        ),
    )

    parser.add_argument(
        "--ransomsim-samples-per-scenario",
        type=int,
        default=28,
        help=(
            "Samples per Ransomsim3-inspired scenario. "
            "Default: 28"
        ),
    )

    parser.add_argument(
        "--reset",
        action="store_true",
        help=(
            "Delete the existing output CSV "
            "before generating the new dataset."
        ),
    )

    args = parser.parse_args()

    # -------------------------------------------------------------
    # Validate arguments
    # -------------------------------------------------------------

    if args.window_seconds <= 0:

        raise ValueError(
            "--window-seconds must be "
            "greater than zero."
        )

    if args.internal_samples_per_scenario <= 0:

        raise ValueError(
            "--internal-samples-per-scenario "
            "must be greater than zero."
        )

    if args.cashcat_samples_per_scenario <= 0:

        raise ValueError(
            "--cashcat-samples-per-scenario "
            "must be greater than zero."
        )

    if args.ransomsim_samples_per_scenario <= 0:

        raise ValueError(
            "--ransomsim-samples-per-scenario "
            "must be greater than zero."
        )

    source_sample_counts = {
        "internal_controlled":
            args.internal_samples_per_scenario,

        "cashcat_inspired":
            args.cashcat_samples_per_scenario,

        "ransomsim3_inspired":
            args.ransomsim_samples_per_scenario,
    }

    # -------------------------------------------------------------
    # Planned total
    # -------------------------------------------------------------

    planned_total = (
        len(BENIGN_SCENARIOS)
        * args.internal_samples_per_scenario
        +
        len(
            [
                source
                for (
                    workload_fn,
                    source,
                ) in RANSOMWARE_LIKE_SCENARIOS.values()
                if source == "internal_controlled"
            ]
        )
        * args.internal_samples_per_scenario
        +
        len(
            [
                source
                for (
                    workload_fn,
                    source,
                ) in RANSOMWARE_LIKE_SCENARIOS.values()
                if source == "cashcat_inspired"
            ]
        )
        * args.cashcat_samples_per_scenario
        +
        len(
            [
                source
                for (
                    workload_fn,
                    source,
                ) in RANSOMWARE_LIKE_SCENARIOS.values()
                if source == "ransomsim3_inspired"
            ]
        )
        * args.ransomsim_samples_per_scenario
    )

    print()
    print(
        f"Planned dataset size: "
        f"{planned_total}"
    )

    if (
        args.internal_samples_per_scenario == 15
        and
        args.cashcat_samples_per_scenario == 40
        and
        args.ransomsim_samples_per_scenario == 28
    ):

        if planned_total != 359:

            raise RuntimeError(
                "Expected 359 samples with the "
                "default source-specific counts."
            )

    if args.reset:

        print(
            "[RESET] Existing dataset will be replaced."
        )

    # -------------------------------------------------------------
    # Generate
    # -------------------------------------------------------------

    generate_dataset(
        duration_seconds=
            args.window_seconds,

        output_csv=
            args.output,

        seed=
            args.seed,

        reset=
            args.reset,

        source_sample_counts=
            source_sample_counts,
    )


# =================================================================
# ENTRY POINT
# =================================================================

if __name__ == "__main__":
    main()