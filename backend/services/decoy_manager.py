"""
Stage 1 / Layer 6B Decoy Manager Adapter (T1.1).

Wraps `ml_model.monitoring.honeypot.Honeypot` without modifying `ml_model/` and
without spawning a second Watchdog Observer.
- Validates target directory (refuses system roots).
- Deploys decoys into `<monitored_dir>/_rg_decoy` (which matches monitor's
  `decoy_markers = ("canary", "decoy", "honeypot", "_rg_decoy")`).
- Tracks created files and their SHA-256 hashes in an in-memory manifest so
  cleanup on `stop()` deletes ONLY files ARGUS created and is idempotent.
- Gated behind `ARGUS_HONEYPOT_ENABLED` (default "true").
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ml_model.monitoring.honeypot import Honeypot

logger = logging.getLogger(__name__)

DECOY_SUBDIR_NAME = "_rg_decoy"
DECOY_MARKERS = ("canary", "decoy", "honeypot", "_rg_decoy")


def is_honeypot_enabled() -> bool:
    return os.getenv("ARGUS_HONEYPOT_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class DecoyManager:
    """Manages ARGUS honeypot decoys inside a validated monitored directory."""

    def __init__(self, log_directory: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._log_directory = log_directory
        self._manifest: Dict[str, str] = {}
        self._decoy_dir: Optional[Path] = None
        self._honeypot: Optional[Honeypot] = None

    @property
    def manifest(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._manifest)

    @property
    def deployed_paths(self) -> List[str]:
        with self._lock:
            return list(self._manifest.keys())

    def deploy(self, monitored_directory: str) -> Tuple[bool, List[str], Optional[str]]:
        """
        Deploy decoys into `<monitored_directory>/_rg_decoy` using `Honeypot.deploy_decoys()`.
        Returns `(deployed, file_paths, error_or_reason)`.
        """
        if not is_honeypot_enabled():
            return False, [], "ARGUS_HONEYPOT_ENABLED is disabled"

        try:
            try:
                from backend.monitor import validate_monitored_directory
            except ImportError:
                from monitor import validate_monitored_directory
            valid, resolved, err_msg = validate_monitored_directory(monitored_directory)
        except Exception as err:
            return False, [], f"Directory validation failed: {err}"

        if not valid:
            return False, [], err_msg or "Invalid monitored directory"

        decoy_dir = Path(resolved) / DECOY_SUBDIR_NAME
        log_dir = self._log_directory or (Path(resolved).parent / ".argus_honeypot_logs")

        with self._lock:
            # Clean any stale prior deployment cleanly before redeploying
            self._cleanup_locked()
            hp = Honeypot(
                honeypot_directory=str(decoy_dir),
                log_directory=str(log_dir),
            )
            # Note: call deploy_decoys() only — DO NOT call hp.start() so the
            # single Watchdog Observer in SystemMonitorService captures all events.
            hp.deploy_decoys()

            manifest: Dict[str, str] = {}
            for fp in hp.deployed_files:
                p = Path(fp).resolve()
                if p.exists() and p.is_file():
                    manifest[str(p)] = _sha256_file(p)

            self._honeypot = hp
            self._decoy_dir = decoy_dir
            self._manifest = manifest
            logger.info("Deployed %d honeypot decoys into %s", len(manifest), decoy_dir)
            return True, list(manifest.keys()), None

    def cleanup(self) -> List[str]:
        """Idempotently remove ONLY decoy files tracked in this manager's manifest."""
        with self._lock:
            return self._cleanup_locked()

    def _cleanup_locked(self) -> List[str]:
        removed: List[str] = []
        for fp_str in list(self._manifest.keys()):
            p = Path(fp_str)
            try:
                if p.exists() and p.is_file():
                    p.unlink()
                    removed.append(fp_str)
            except Exception as err:
                logger.warning("Failed deleting decoy %s: %s", fp_str, err)
            finally:
                self._manifest.pop(fp_str, None)

        if self._decoy_dir is not None and self._decoy_dir.exists() and self._decoy_dir.is_dir():
            try:
                # Only remove the decoy subfolder if empty (never deletes user files)
                if not any(self._decoy_dir.iterdir()):
                    self._decoy_dir.rmdir()
            except Exception as err:
                logger.debug("Decoy subdir removal skipped (%s): %s", self._decoy_dir, err)

        self._decoy_dir = None
        self._honeypot = None
        return removed

    def is_decoy_path(self, candidate_path: str) -> bool:
        if not candidate_path:
            return False
        low = str(candidate_path).lower()
        if any(m in low for m in DECOY_MARKERS):
            return True
        try:
            resolved = str(Path(candidate_path).resolve())
        except Exception:
            resolved = str(candidate_path)
        with self._lock:
            return resolved in self._manifest
