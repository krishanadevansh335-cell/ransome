"""
C0.3 Deterministic scenario generators for file-based classification tests.

Every generator enforces a hard path guard: target_dir must reside under
`tempfile.gettempdir()` and never touch system roots or user folders.
"""

from __future__ import annotations

import os
import random
import tempfile
import time
from pathlib import Path
from typing import List


def assert_safe_temp_dir(target_dir: Path) -> Path:
    resolved = target_dir.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if resolved == resolved.anchor or str(resolved).upper().startswith("C:\\WINDOWS"):
        raise ValueError(f"Refusing system root path: {resolved}")
    try:
        resolved.relative_to(temp_root)
    except ValueError as err:
        raise ValueError(f"Target path {resolved} must be under {temp_root}") from err
    return resolved


def _seeded_bytes(rng: random.Random, size: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(size))


def empty(tmp_path: Path, seed: int = 0) -> List[Path]:
    assert_safe_temp_dir(tmp_path)
    return []


def benign_edit(tmp_path: Path, seed: int = 42) -> List[Path]:
    target = assert_safe_temp_dir(tmp_path)
    rng = random.Random(seed)
    touched: List[Path] = []
    for i in range(3):
        p = target / f"note_{i}.txt"
        p.write_text(f"Normal user note {i} seed={rng.randint(100, 999)}\n", encoding="utf-8")
        touched.append(p)
    return touched


def bulk_copy_lowentropy(tmp_path: Path, seed: int = 42, n: int = 30) -> List[Path]:
    target = assert_safe_temp_dir(tmp_path)
    rng = random.Random(seed)
    touched: List[Path] = []
    base = ("Report line A\nReport line B\n" * 16).encode("utf-8")
    for i in range(n):
        p = target / f"copy_{i:03d}.txt"
        p.write_bytes(base + f"#{rng.randint(1, 9999)}\n".encode("utf-8"))
        touched.append(p)
    return touched


def crypto_burst(tmp_path: Path, seed: int = 42, n: int = 25, spread_seconds: float = 0.0) -> List[Path]:
    target = assert_safe_temp_dir(tmp_path)
    rng = random.Random(seed)
    touched: List[Path] = []
    delay = (spread_seconds / max(1, n)) if spread_seconds > 0 else 0.0
    for i in range(n):
        src = target / f"doc_{i:03d}.txt"
        src.write_bytes(_seeded_bytes(rng, 2048))
        dst = target / f"doc_{i:03d}.txt.locked"
        src.rename(dst)
        touched.append(dst)
        if delay > 0:
            time.sleep(delay)
    return touched


def locker_like(tmp_path: Path, seed: int = 42) -> List[Path]:
    target = assert_safe_temp_dir(tmp_path)
    rng = random.Random(seed)
    touched: List[Path] = []
    note = target / "HOW_TO_DECRYPT.txt"
    note.write_text(f"SIMULATED LOCKER NOTE {rng.randint(1000, 9999)}\n", encoding="utf-8")
    touched.append(note)
    for i in range(4):
        p = target / f"ui_state_{i}.cfg"
        p.write_text(f"shell=locked_{i}\n" * 4, encoding="utf-8")
        touched.append(p)
    return touched


def preexisting_encrypted(tmp_path: Path, seed: int = 42, n: int = 500) -> List[Path]:
    target = assert_safe_temp_dir(tmp_path)
    rng = random.Random(seed)
    touched: List[Path] = []
    for i in range(n):
        p = target / f"pre_{i:04d}.txt.locked"
        p.write_bytes(_seeded_bytes(rng, 512))
        touched.append(p)
    return touched
