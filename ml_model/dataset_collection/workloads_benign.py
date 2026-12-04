"""
Controlled benign filesystem workloads.

All workloads operate ONLY inside the directory supplied to them.

These workloads do not interact with the user's normal filesystem.
"""

from __future__ import annotations

import shutil
import time
from pathlib import Path


# ----------------------------------------------------------------------
# Helper
# ----------------------------------------------------------------------

def _ensure_directory(directory: Path) -> None:
    directory.mkdir(
        parents=True,
        exist_ok=True,
    )


# ----------------------------------------------------------------------
# 1. Idle baseline
# ----------------------------------------------------------------------

def idle_baseline(
    directory: Path,
    duration_seconds: float = 5.0,
) -> None:
    """
    Perform no meaningful filesystem activity.

    This captures background process/system telemetry.
    """

    _ensure_directory(directory)

    time.sleep(max(0.1, duration_seconds))


# ----------------------------------------------------------------------
# 2. Document creation/editing
# ----------------------------------------------------------------------

def document_creation_editing(
    directory: Path,
    file_count: int = 20,
) -> None:
    """
    Simulates normal document creation and periodic editing.
    """

    _ensure_directory(directory)

    for index in range(file_count):

        file_path = directory / f"document_{index:03d}.txt"

        content = (
            "This is a normal document created for a controlled "
            "ransomware detection dataset experiment.\n"
        )

        file_path.write_text(
            content,
            encoding="utf-8",
        )

        time.sleep(0.03)

        with file_path.open(
            "a",
            encoding="utf-8",
        ) as file:

            file.write(
                "Additional normal document content.\n"
            )

        time.sleep(0.03)


# ----------------------------------------------------------------------
# 3. Source-code/build-like activity
# ----------------------------------------------------------------------

def source_code_build_like_activity(
    directory: Path,
    file_count: int = 30,
) -> None:
    """
    Simulates normal software development activity.

    Creates source files and build-like output files.
    """

    _ensure_directory(directory)

    source_dir = directory / "src"
    build_dir = directory / "build"

    source_dir.mkdir()
    build_dir.mkdir()

    for index in range(file_count):

        source_file = (
            source_dir /
            f"module_{index:03d}.py"
        )

        source_file.write_text(
            (
                f"# Controlled source file {index}\n"
                "def example_function():\n"
                "    return 42\n"
            ),
            encoding="utf-8",
        )

        time.sleep(0.02)

        output_file = (
            build_dir /
            f"module_{index:03d}.obj"
        )

        output_file.write_bytes(
            bytes(
                ((index + j) % 256)
                for j in range(512)
            )
        )

        time.sleep(0.02)


# ----------------------------------------------------------------------
# 4. Copy/extraction-like activity
# ----------------------------------------------------------------------

def file_copy_and_extraction_like_activity(
    directory: Path,
    file_count: int = 25,
) -> None:
    """
    Simulates ordinary file copying/extraction activity.
    """

    _ensure_directory(directory)

    source_dir = directory / "source"
    extracted_dir = directory / "extracted"

    source_dir.mkdir()
    extracted_dir.mkdir()

    for index in range(file_count):

        source_file = (
            source_dir /
            f"archive_file_{index:03d}.dat"
        )

        source_file.write_bytes(
            bytes(
                ((index * 7 + j) % 256)
                for j in range(2048)
            )
        )

    time.sleep(0.2)

    for index in range(file_count):

        source_file = (
            source_dir /
            f"archive_file_{index:03d}.dat"
        )

        destination_file = (
            extracted_dir /
            f"extracted_{index:03d}.dat"
        )

        shutil.copy2(
            source_file,
            destination_file,
        )

        time.sleep(0.03)


# ----------------------------------------------------------------------
# 5. Routine cleanup
# ----------------------------------------------------------------------

def routine_cleanup(
    directory: Path,
    file_count: int = 30,
) -> None:
    """
    Simulates normal temporary-file cleanup.
    """

    _ensure_directory(directory)

    temp_dir = directory / "temporary_files"
    temp_dir.mkdir()

    for index in range(file_count):

        file_path = (
            temp_dir /
            f"temp_{index:03d}.tmp"
        )

        file_path.write_text(
            "Temporary application data.\n",
            encoding="utf-8",
        )

    time.sleep(0.2)

    for file_path in temp_dir.iterdir():

        if file_path.is_file():

            file_path.unlink()

            time.sleep(0.02)