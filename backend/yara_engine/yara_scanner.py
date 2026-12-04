"""Read-only local YARA file and directory scanner with caching, timeouts, and cancellation."""

from __future__ import annotations

import hashlib
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yara

from .rule_manager import DEFAULT_EXTERNALS, YaraRuleManager, default_rule_manager
from .scan_limits import ScanLimits, is_excluded_path
from .scan_result import YaraMatchRecord, YaraScanSummary


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class YaraScanner:
    """Safe, read-only, bounded local YARA scanner with (file_sha256, rule_sha256) cache."""

    def __init__(
        self,
        rule_manager: Optional[YaraRuleManager] = None,
        limits: Optional[ScanLimits] = None,
    ) -> None:
        self.rule_manager = rule_manager or default_rule_manager
        self.limits = limits or ScanLimits()
        self._lock = threading.Lock()
        self._cache: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self._scans: Dict[str, Dict[str, Any]] = {}
        self._cancel_flags: Dict[str, threading.Event] = {}

    def cancel_scan(self, scan_id: str) -> bool:
        with self._lock:
            ev = self._cancel_flags.get(scan_id)
            if ev:
                ev.set()
                return True
        return False

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._scans.get(scan_id)

    def scan_file(
        self,
        file_path: str | Path,
        incident_id: Optional[str] = None,
        artifact_id: Optional[str] = None,
        scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        sid = scan_id or f"yara-{uuid.uuid4().hex[:12]}"
        t0 = time.perf_counter()
        p = Path(file_path).resolve()

        summary = YaraScanSummary(
            scan_id=sid,
            incident_id=incident_id,
            target=str(p),
            scan_timestamp=_utc_now_iso(),
            yara_version=yara.__version__,
            rule_source=self.rule_manager.source_name,
            rule_source_version=self.rule_manager.source_version,
            rule_sha256=self.rule_manager.combined_rule_sha256,
        )

        if self.rule_manager.compiled_rules is None:
            summary.scan_status = "INCOMPLETE_NO_RULES"
            summary.errors.append("No compiled YARA rules loaded")
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        if not self.limits.follow_symlinks and p.is_symlink():
            summary.files_skipped = 1
            summary.skipped_files.append({"path": str(p), "reason": "Symlink skipped by policy"})
            summary.scan_status = "SKIPPED"
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        if not p.exists() or not p.is_file():
            summary.scan_status = "ERROR"
            summary.errors.append("File does not exist or is not a regular file")
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        try:
            st_before = p.stat()
        except OSError as err:
            summary.files_skipped = 1
            summary.skipped_files.append({"path": str(p), "reason": f"Permission/stat error: {err}"})
            summary.scan_status = "INCOMPLETE_ACCESS_ERROR"
            summary.errors.append(str(err))
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        if st_before.st_size > self.limits.max_file_size_bytes:
            summary.files_skipped = 1
            summary.skipped_files.append({"path": str(p), "reason": f"Exceeds max_file_size_bytes ({st_before.st_size})"})
            summary.scan_status = "SKIPPED_SIZE_LIMIT"
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        try:
            file_sha256 = _sha256_file(p)
            st_after = p.stat()
            if (st_after.st_mtime_ns != st_before.st_mtime_ns) or (st_after.st_size != st_before.st_size):
                summary.files_skipped = 1
                summary.skipped_files.append({"path": str(p), "reason": "File modified during scan"})
                summary.scan_status = "ABORTED_FILE_CHANGED"
                summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
                return summary.to_dict()
        except OSError as err:
            summary.files_skipped = 1
            summary.skipped_files.append({"path": str(p), "reason": f"Read error: {err}"})
            summary.scan_status = "INCOMPLETE_ACCESS_ERROR"
            summary.errors.append(str(err))
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        cache_key = (file_sha256, self.rule_manager.combined_rule_sha256)
        with self._lock:
            cached = self._cache.get(cache_key)
        if cached is not None:
            summary.files_scanned = 1
            summary.cache_hits = 1
            summary.matches = list(cached)
            summary.matches_count = len(cached)
            summary.scan_status = "MATCHED" if cached else "CLEAN"
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        ext_vars = dict(DEFAULT_EXTERNALS)
        ext_vars.update({"filename": p.name, "filepath": str(p), "extension": p.suffix.lower()})

        try:
            raw_matches = self.rule_manager.compiled_rules.match(
                str(p),
                externals=ext_vars,
                timeout=self.limits.per_file_timeout_seconds,
            )
        except yara.TimeoutError as err:
            summary.scan_status = "TIMEOUT"
            summary.errors.append(f"YARA timeout: {err}")
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()
        except yara.Error as err:
            summary.scan_status = "ERROR"
            summary.errors.append(f"YARA error: {err}")
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        records: List[Dict[str, Any]] = []
        for m in raw_matches[: self.limits.max_results]:
            # Record offsets and identifiers only; never expose raw matched file content
            str_meta = [
                {"identifier": sm.identifier, "offset": inst.offset, "length": inst.matched_length}
                for sm in m.strings
                for inst in sm.instances[:10]
            ]
            sev = str((m.meta or {}).get("severity", "high")).lower()
            rec = YaraMatchRecord(
                scan_id=sid,
                incident_id=incident_id,
                artifact_id=artifact_id,
                file_path=str(p),
                file_name=p.name,
                file_size=st_before.st_size,
                file_sha256=file_sha256,
                scan_timestamp=summary.scan_timestamp,
                yara_version=yara.__version__,
                rule_name=m.rule,
                rule_namespace=m.namespace,
                rule_source=self.rule_manager.source_name,
                rule_source_version=self.rule_manager.source_version,
                rule_sha256=self.rule_manager.combined_rule_sha256,
                matched_strings=str_meta,
                external_variables=ext_vars,
                severity=sev,
                classification="malware_signature_match",
                scan_status="MATCHED",
            ).to_dict()
            records.append(rec)

        with self._lock:
            self._cache[cache_key] = records

        summary.files_scanned = 1
        summary.matches = records
        summary.matches_count = len(records)
        summary.scan_status = "MATCHED" if records else "CLEAN"
        summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        with self._lock:
            self._scans[sid] = summary.to_dict()
        return summary.to_dict()

    def scan_directory(
        self,
        directory: str | Path,
        incident_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        sid = f"yara-dir-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        with self._lock:
            self._cancel_flags[sid] = cancel_ev

        t0 = time.perf_counter()
        root = Path(directory).resolve()
        summary = YaraScanSummary(
            scan_id=sid,
            incident_id=incident_id,
            target=str(root),
            scan_timestamp=_utc_now_iso(),
            yara_version=yara.__version__,
            rule_source=self.rule_manager.source_name,
            rule_source_version=self.rule_manager.source_version,
            rule_sha256=self.rule_manager.combined_rule_sha256,
        )

        if is_excluded_path(root, self.limits):
            summary.scan_status = "REJECTED_EXCLUDED_PATH"
            summary.errors.append(f"Directory excluded by scan policy: {root}")
            summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            return summary.to_dict()

        root_depth = len(root.parts)
        for cur_root, dirs, files in os.walk(root, followlinks=self.limits.follow_symlinks):
            cur_p = Path(cur_root)
            if len(cur_p.parts) - root_depth >= self.limits.max_depth:
                dirs[:] = []
            dirs[:] = [d for d in dirs if not is_excluded_path(cur_p / d, self.limits)]

            for fname in files:
                if cancel_ev.is_set():
                    summary.scan_status = "CANCELLED"
                    break
                if (time.monotonic() - (t0 / 1.0)) and (time.perf_counter() - t0) >= self.limits.max_scan_seconds:
                    summary.scan_status = "TIMEOUT"
                    break
                if summary.matches_count >= self.limits.max_results:
                    summary.scan_status = "TRUNCATED_MAX_RESULTS"
                    break

                fres = self.scan_file(cur_p / fname, incident_id=incident_id, scan_id=sid)
                summary.files_scanned += fres.get("files_scanned", 0)
                summary.files_skipped += fres.get("files_skipped", 0)
                summary.cache_hits += fres.get("cache_hits", 0)
                summary.skipped_files.extend(fres.get("skipped_files", []))
                summary.errors.extend(fres.get("errors", []))
                summary.matches.extend(fres.get("matches", []))
                summary.matches_count = len(summary.matches)

            if summary.scan_status in ("CANCELLED", "TIMEOUT", "TRUNCATED_MAX_RESULTS"):
                break

        if summary.scan_status == "COMPLETED":
            summary.scan_status = "MATCHED" if summary.matches_count > 0 else "CLEAN"
        summary.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        with self._lock:
            self._scans[sid] = summary.to_dict()
        return summary.to_dict()


default_yara_scanner = YaraScanner()
