"""
Backend Feature Extraction Service.
Provides a modular architecture for extracting file metadata, behavioral metrics,
and system signals without hardcoding unverified ML schema assumptions.
"""

import os
import math
import logging
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of byte data (0.0 to 8.0).
    Returns 0.0 for empty data.
    """
    if not data:
        return 0.0
    length = len(data)
    frequency = {}
    for b in data:
        frequency[b] = frequency.get(b, 0) + 1
    entropy = 0.0
    for count in frequency.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_file_features(file_path: str) -> dict:
    """
    Safely extract physical file attributes (size, extension, entropy, access times).
    Handles nonexistent, inaccessible, deleted, or directory paths gracefully.
    """
    features = {
        "file_exists": False,
        "is_file": False,
        "is_directory": False,
        "file_size_bytes": 0,
        "file_extension": "",
        "entropy": 0.0,
        "created_timestamp": None,
        "modified_timestamp": None,
        "is_accessible": False,
        "error": None
    }

    if not file_path:
        features["error"] = "Empty file path provided"
        return features

    path = Path(file_path)
    features["file_extension"] = path.suffix.lower()

    try:
        if not path.exists():
            features["error"] = "File does not exist or was deleted"
            return features

        features["file_exists"] = True

        if path.is_dir():
            features["is_directory"] = True
            features["error"] = "Target path is a directory"
            return features

        features["is_file"] = True

        stat = path.stat()
        features["file_size_bytes"] = stat.st_size
        features["created_timestamp"] = datetime.fromtimestamp(stat.st_ctime, timezone.utc).isoformat()
        features["modified_timestamp"] = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()

        if stat.st_size > 0:
            with open(path, "rb") as f:
                sample_bytes = f.read(65536)
                features["entropy"] = calculate_entropy(sample_bytes)

        features["is_accessible"] = True

    except PermissionError:
        features["error"] = "Permission denied while accessing file"
        logger.warning(f"Permission error extracting features for: {file_path}")
    except OSError as os_err:
        features["error"] = f"OS error accessing file: {str(os_err)}"
        logger.warning(f"OS error extracting features for {file_path}: {os_err}")
    except Exception as err:
        features["error"] = f"Unexpected error: {str(err)}"
        logger.error(f"Unexpected error extracting features for {file_path}: {err}")

    return features


def extract_behavior_features(events_window: list, window_seconds: float = 30.0) -> dict:
    """
    Extract sliding window behavioral metrics from normalized Watchdog events.
    Computes event frequencies, event type distributions, and modification rates.
    """
    total_events = len(events_window) if events_window else 0
    event_types = {"CREATED": 0, "MODIFIED": 0, "DELETED": 0, "MOVED": 0, "RENAMED": 0, "OTHER": 0}
    extensions_touched = set()

    if events_window:
        for evt in events_window:
            etype = (evt.get("event_type") or evt.get("type") or "OTHER").upper()
            if etype in event_types:
                event_types[etype] += 1
            else:
                event_types["OTHER"] += 1

            fn = evt.get("file_name") or evt.get("file") or ""
            ext = Path(fn).suffix.lower()
            if ext:
                extensions_touched.add(ext)

    rate_per_sec = round(total_events / max(window_seconds, 1.0), 2)
    renamed_total = event_types["RENAMED"] + event_types["MOVED"]

    return {
        "window_seconds": window_seconds,
        "total_events": total_events,
        "event_rate_per_second": rate_per_sec,
        "created_count": event_types["CREATED"],
        "modified_count": event_types["MODIFIED"],
        "deleted_count": event_types["DELETED"],
        "moved_count": renamed_total,
        "renamed_count": renamed_total,
        "unique_extensions_count": len(extensions_touched),
        "unique_extensions": list(extensions_touched)
    }


def extract_system_features() -> dict:
    """
    Extract system-level operational indicators.
    """
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "platform": os.name,
        "cpu_count": os.cpu_count() or 1,
        "process_id": os.getpid()
    }


def extract_features(file_path: str = None, events_window: list = None, window_seconds: float = 30.0) -> dict:
    """
    Combined feature extractor producing a structured feature dictionary.
    Decouples raw event telemetry from downstream ML prediction pipelines.
    """
    file_feats = extract_file_features(file_path) if file_path else {}
    behavior_feats = extract_behavior_features(events_window, window_seconds) if events_window is not None else {}
    system_feats = extract_system_features()

    return {
        "file_features": file_feats,
        "behavior_features": behavior_feats,
        "system_features": system_feats,
        "extracted_at": datetime.now(timezone.utc).isoformat()
    }
