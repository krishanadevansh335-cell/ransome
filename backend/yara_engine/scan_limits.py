"""Safe scanning boundaries and default exclusions for YARA."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Tuple


DEFAULT_EXCLUDED_PARTS: Tuple[str, ...] = (
    ".venv",
    "venv",
    "node_modules",
    ".git",
    "__pycache__",
    "tools/vendor",
    "tools\\vendor",
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
)


@dataclass(frozen=True)
class ScanLimits:
    max_file_size_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_scan_seconds: float = 30.0
    per_file_timeout_seconds: int = 5
    max_depth: int = 6
    max_results: int = 200
    follow_symlinks: bool = False
    excluded_substrings: Tuple[str, ...] = field(default_factory=lambda: DEFAULT_EXCLUDED_PARTS)


def is_excluded_path(path: Path, limits: ScanLimits) -> bool:
    norm = str(path.resolve()).lower()
    return any(ex in norm for ex in limits.excluded_substrings)
