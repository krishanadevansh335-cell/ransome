"""
SAFE ransomware-like behavioral simulations.

IMPORTANT:
These functions are NOT ransomware.

They only generate controlled filesystem behavior inside a disposable
temporary directory for ML dataset collection.

They do not:
- infect systems
- persist
- evade detection
- propagate
- access user files
- encrypt user files
- delete files outside the supplied directory
"""

from __future__ import annotations

import os
import secrets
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


def _create_dummy_files(
    directory: Path,
    file_count: int,
    size: int = 4096,
) -> list[Path]:

    files: list[Path] = []

    for index in range(file_count):

        file_path = (
            directory /
            f"victim_{index:04d}.txt"
        )

        file_path.write_bytes(
            bytes(
                ((index + j) % 256)
                for j in range(size)
            )
        )

        files.append(file_path)

    return files


# ----------------------------------------------------------------------
# 1. High entropy transformation simulation
# ----------------------------------------------------------------------

def mass_high_entropy_transformation(
    directory: Path,
    file_count: int = 50,
    file_size: int = 8192,
) -> None:
    """
    Simulates mass high-entropy transformation.

    Disposable files are overwritten with random-looking bytes.

    This is NOT encryption and does not operate on real user files.
    """

    _ensure_directory(directory)

    files = _create_dummy_files(
        directory=directory,
        file_count=file_count,
        size=file_size,
    )

    time.sleep(0.2)

    for file_path in files:

        random_data = secrets.token_bytes(
            file_size
        )

        with file_path.open("wb") as file:

            file.write(random_data)

        time.sleep(0.01)


# ----------------------------------------------------------------------
# 2. Mass extension rename simulation
# ----------------------------------------------------------------------

def mass_extension_rename(
    directory: Path,
    file_count: int = 100,
) -> None:
    """
    Simulates mass extension changes.

    Files are renamed to harmless test extensions.
    """

    _ensure_directory(directory)

    files = _create_dummy_files(
        directory=directory,
        file_count=file_count,
        size=1024,
    )

    time.sleep(0.2)

    extensions = [
        ".locked",
        ".enc",
        ".crypto",
    ]

    for index, file_path in enumerate(files):

        extension = extensions[
            index % len(extensions)
        ]

        new_path = file_path.with_suffix(
            extension
        )

        file_path.rename(new_path)

        time.sleep(0.01)


# ----------------------------------------------------------------------
# 3. Destructive delete/replace simulation
# ----------------------------------------------------------------------

def destructive_delete_replace(
    directory: Path,
    file_count: int = 80,
) -> None:
    """
    Simulates rapid deletion of disposable files followed by creation
    of a harmless test note.

    Only files inside the supplied temporary directory are affected.
    """

    _ensure_directory(directory)

    files = _create_dummy_files(
        directory=directory,
        file_count=file_count,
        size=2048,
    )

    time.sleep(0.2)

    for file_path in files:

        if file_path.exists():

            file_path.unlink()

            time.sleep(0.01)

    note_path = directory / "TEST_RANSOM_NOTE.txt"

    note_path.write_text(
        (
            "CONTROLLED DATASET SIMULATION\n\n"
            "This is NOT a real ransom note.\n"
            "This file exists only for ransomware-like "
            "behavioral dataset collection.\n"
        ),
        encoding="utf-8",
    )


# ----------------------------------------------------------------------
# 4. Rapid burst creation simulation
# ----------------------------------------------------------------------

def rapid_burst_creation(
    directory: Path,
    file_count: int = 150,
) -> None:
    """
    Rapidly creates many disposable files.

    This simulates a high-rate file creation burst.
    """

    _ensure_directory(directory)

    for index in range(file_count):

        file_path = (
            directory /
            f"payload_sim_{index:05d}.tmp"
        )

        file_path.write_bytes(
            os.urandom(512)
        )

        time.sleep(0.005)