"""
Real-life backend detection services:
1. Quick folder behavioral check (isolated temporary BehavioralWindow session)
2. Safe static single file inspection (safe entropy, hash, metadata calculation, NO EXECUTION)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

try:
    from backend.database import get_db_connection
    from backend.socket_events import (
        broadcast_status_change,
        socketio,
    )
    from backend.rulebook_engine import rulebook_executor, triage_threat
except ImportError:
    from database import get_db_connection
    from socket_events import (
        broadcast_status_change,
        socketio,
    )
    from rulebook_engine import rulebook_executor, triage_threat

from ml_model.feature_extraction.entropy import calculate_entropy, calculate_file_entropy
from ml_model.monitoring.behavioral_window import BehavioralWindow
from ml_model.monitoring.unified_telemetry import UnifiedTelemetry

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OBSERVATION_SECONDS = 30.0
MIN_OBSERVATION_SECONDS = 5.0
MAX_OBSERVATION_SECONDS = 300.0
DEFAULT_FOLDER_SCAN_MAX_FILES = 1000
DEFAULT_FOLDER_SCAN_MAX_BYTES = 65536
DEFAULT_FOLDER_SCAN_TIME_BUDGET = 20.0

RANSOM_NOTE_MARKERS = (
    "how_to_decrypt",
    "decrypt_instruction",
    "readme_for_decrypt",
    "ransom_note",
    "recover_files",
    "restore_files",
    "_readme.txt",
    "how_to_recover",
)

RISK_LEVEL_ORDER = {
    "LOW": 0,
    "SAFE": 0,
    "GUARDED": 1,
    "MEDIUM": 2,
    "SUSPICIOUS": 3,
    "HIGH": 3,
    "CRITICAL": 4,
    "RANSOMWARE": 4,
}


def _collect_live_layer6_signals(layer2_result: dict) -> tuple[dict, dict, dict]:
    """Collect Layer 6A/6B signals from monitor_service when live monitoring is active."""
    monitor_running = False
    layer6a: dict = {}
    layer6b: dict = {}
    try:
        try:
            from backend.monitor import monitor_service
        except ImportError:
            from monitor import monitor_service
        monitor_running = bool(getattr(monitor_service, "is_monitoring", False))
        if monitor_running:
            layer6a = monitor_service._collect_layer6a_signals() or {}
            layer6b = monitor_service._collect_layer6b_signals(layer2_result) or {}
    except Exception as err:
        logger.debug("Monitor Layer 6 collection skipped in quick check: %s", err)

    signals_available = {
        "layer2": True,
        "layer6a": bool(layer6a),
        "layer6b": bool(layer6b),
        "monitor_running": monitor_running,
    }
    return layer6a, layer6b, signals_available


def validate_check_directory(candidate: str | None) -> tuple[bool, str, str | None]:
    """
    Validate target directory for a quick folder check.
    Returns: (is_valid, resolved_path, error_message)
    """
    if not candidate or not str(candidate).strip():
        return False, "", "Directory path is required."

    candidate_str = str(candidate).strip()
    try:
        resolved = Path(candidate_str).resolve()
    except Exception as err:
        return False, candidate_str, f"Invalid path syntax: {err}"

    resolved_str = str(resolved)
    norm_upper = resolved_str.upper()

    forbidden = {"C:\\", "C:", "/", "\\", "C:\\WINDOWS", "C:\\WINDOWS\\SYSTEM32"}
    if norm_upper in forbidden or norm_upper.startswith("C:\\WINDOWS\\") or norm_upper == "C:\\PROGRAM FILES":
        return False, resolved_str, f"Directory '{resolved_str}' is a protected system location and cannot be scanned."

    if not resolved.exists():
        return False, resolved_str, f"Directory '{resolved_str}' does not exist."

    if not resolved.is_dir():
        return False, resolved_str, f"Path '{resolved_str}' is not a directory."

    if not os.access(resolved_str, os.R_OK):
        return False, resolved_str, f"Directory '{resolved_str}' is not accessible/readable."

    return True, resolved_str, None


class IsolatedFolderEventHandler(FileSystemEventHandler):
    """Event handler capturing events for an isolated folder check session."""

    def __init__(self, session: "FolderCheckSession") -> None:
        super().__init__()
        self.session = session
        self._recent_renames: dict[str, float] = {}

    def _clean_recent_renames(self, now: float) -> None:
        expired = [p for p, ts in self._recent_renames.items() if now - ts > 2.0]
        for p in expired:
            self._recent_renames.pop(p, None)

    def process_event(self, event_type: str, src_path: str, dest_path: str | None = None) -> None:
        if not src_path:
            return
        now = time.time()
        self._clean_recent_renames(now)
        file_path = str(dest_path or src_path)
        norm_type = "RENAMED" if event_type.upper() in ("MOVED", "RENAMED") else event_type.upper()
        self.session.record_event(norm_type, file_path)

    def on_created(self, event) -> None:
        if not event.is_directory:
            self.process_event("CREATED", event.src_path)

    def on_modified(self, event) -> None:
        if not event.is_directory:
            now = time.time()
            self._clean_recent_renames(now)
            if event.src_path in self._recent_renames:
                return
            self.process_event("MODIFIED", event.src_path)

    def on_deleted(self, event) -> None:
        if not event.is_directory:
            self.process_event("DELETED", event.src_path)

    def on_moved(self, event) -> None:
        if not event.is_directory:
            dest = getattr(event, "dest_path", None)
            if dest:
                self._recent_renames[dest] = time.time()
            self.process_event("RENAMED", event.src_path, dest)


class FolderCheckSession:
    """Manages one isolated temporary folder check session."""

    def __init__(self, session_id: str, directory: str, duration_seconds: float = DEFAULT_OBSERVATION_SECONDS) -> None:
        self.session_id = session_id
        self.directory = directory
        self.duration_seconds = float(duration_seconds)
        self.status = "STARTING"
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.completed_at: Optional[str] = None
        self.events_observed = 0
        self.features: Dict[str, Any] = {}
        self.feature_count = 33
        self.prediction: Optional[Dict[str, Any]] = None
        self.risk_decision: Optional[Dict[str, Any]] = None
        self.alert: Optional[Dict[str, Any]] = None
        self.triage: Optional[Dict[str, Any]] = None
        self.rulebook: Optional[Dict[str, Any]] = None
        self.signals_available: Dict[str, Any] = {
            "layer2": True,
            "layer6a": False,
            "layer6b": False,
            "monitor_running": False,
        }
        self.classification_basis: Optional[str] = None
        self.pre_existing_scan: Optional[Dict[str, Any]] = None
        self.incident_id: Optional[str] = None
        self.error: Optional[str] = None

        self.behavioral_window = BehavioralWindow(duration_seconds=self.duration_seconds)
        self.observer: Optional[Observer] = None
        self.handler = IsolatedFolderEventHandler(self)
        self.thread: Optional[threading.Thread] = None
        self.lock = threading.Lock()

    def start(self) -> None:
        self.behavioral_window.start()
        self.observer = Observer()
        self.observer.schedule(self.handler, self.directory, recursive=True)
        self.observer.start()
        self.status = "OBSERVING"

        self.thread = threading.Thread(target=self._run_observation, daemon=True)
        self.thread.start()

        self._emit_status()

    def record_event(self, event_type: str, file_path: str) -> None:
        bw_event_type = "MOVED" if event_type.upper() in ("RENAMED", "MOVED") else event_type.upper()
        with self.lock:
            if self.behavioral_window and self.behavioral_window.is_active:
                try:
                    self.behavioral_window.add_event(
                        event_type=bw_event_type,
                        file_path=file_path,
                        timestamp=time.time(),
                    )
                    self.events_observed += 1
                except RuntimeError:
                    pass

    def _run_observation(self) -> None:
        time.sleep(self.duration_seconds)
        self._complete()

    def _complete(self) -> None:
        if self.observer is not None:
            try:
                self.observer.stop()
                self.observer.join(timeout=2)
            except Exception as err:
                logger.debug("Quick check observer stop: %s", err)
            self.observer = None

        try:
            result = self.behavioral_window.finalize()
        except Exception as err:
            logger.exception("Quick check window finalization failed: %s", err)
            with self.lock:
                self.status = "FAILED"
                self.error = str(err)
                self.completed_at = datetime.now(timezone.utc).isoformat()
            self._emit_status()
            return

        events_observed = int(result.get("events_observed", 0) or 0)
        self.features = result.get("features", {})
        self.feature_count = int(result.get("feature_count", 33) or 33)
        pre_scan = scan_pre_existing_indicators(self.directory)

        if events_observed <= 0:
            with self.lock:
                self.pre_existing_scan = pre_scan
                self.status = "NO_ACTIVITY_OBSERVED"
                self.classification_basis = (
                    "pre_existing_static_indicators"
                    if pre_scan.get("verdict_tag") == "PRE_EXISTING_INDICATORS"
                    else "no_activity_observed"
                )
                self.completed_at = datetime.now(timezone.utc).isoformat()
            logger.info("Quick check on %s completed with NO_ACTIVITY_OBSERVED.", self.directory)
            self._emit_status()
            return

        # Forward real events to UnifiedTelemetry for Layer 3/4/5
        layer6a, layer6b, signals_available = _collect_live_layer6_signals(result)
        try:
            telemetry = UnifiedTelemetry(
                jsonl_path=(
                    PROJECT_ROOT
                    / "ml_model"
                    / "monitoring"
                    / "logs"
                    / "unified_telemetry"
                    / "quick_checks.jsonl"
                ),
                auto_prediction=True,
                auto_risk_decision=True,
                auto_alert=True,
            )

            record = telemetry.build_and_save_record(
                layer2=result,
                layer6a=layer6a,
                layer6b=layer6b,
                extra={
                    "session_id": self.session_id,
                    "target_directory": self.directory,
                    "source": "quick_folder_check",
                    "window_event_count": events_observed,
                    "signals_available": signals_available,
                },
            )

            with self.lock:
                self.pre_existing_scan = pre_scan
                self.signals_available = signals_available
                self.prediction = record.get("prediction")
                self.risk_decision = record.get("risk_decision")
                self.alert = record.get("alert")
                self.status = "COMPLETED"
                self.completed_at = datetime.now(timezone.utc).isoformat()

                pred_label = str(
                    (self.prediction or {}).get("classification")
                    or (self.prediction or {}).get("prediction")
                    or ""
                ).upper()
                risk_level = str((self.risk_decision or {}).get("risk_level", "")).upper()
                min_risk = os.getenv("ARGUS_TRIAGE_MIN_RISK_LEVEL", "GUARDED").strip().upper()
                min_rank = RISK_LEVEL_ORDER.get(min_risk, 1)
                current_rank = RISK_LEVEL_ORDER.get(risk_level, 0)

                if pred_label == "RANSOMWARE" or current_rank >= min_rank:
                    self.triage = triage_threat(
                        features=self.features,
                        evidence={
                            "layer6a": layer6a,
                            "layer6b": layer6b,
                            "signals_available": signals_available,
                        },
                        prediction=self.prediction,
                    )
                    self.classification_basis = (
                        "live_events_and_layer6_telemetry"
                        if (layer6a or layer6b)
                        else "live_events_ml_and_risk_gate"
                    )
                    self.rulebook = rulebook_executor.trigger(
                        ransomware_type=self.triage["ransomware_type"],
                        session_id=self.session_id,
                        context={"directory": self.directory, "source": "quick_folder_check"},
                        async_exec=True,
                    )
                    if os.getenv("ARGUS_FOLDER_CHECK_CREATES_INCIDENT", "false").strip().lower() in ("1", "true", "yes") and self.triage.get("ransomware_type") != "INSUFFICIENT_EVIDENCE":
                        self.incident_id = self._create_stage6_incident(risk_level)
                else:
                    self.classification_basis = "below_triage_risk_threshold"

            self._persist_session_record(record)

        except Exception as err:
            logger.exception("Quick check ML inference failed: %s", err)
            with self.lock:
                self.status = "FAILED"
                self.error = str(err)
                self.completed_at = datetime.now(timezone.utc).isoformat()

        self._emit_status()

    def _create_stage6_incident(self, risk_level: str) -> Optional[str]:
        """Opt-in idempotent Stage 6 incident creation for quick folder checks."""
        try:
            try:
                from backend.incident_manager import incident_manager
            except ImportError:
                from incident_manager import incident_manager
            sev_map = {
                "CRITICAL": "critical",
                "RANSOMWARE": "critical",
                "HIGH": "high",
                "SUSPICIOUS": "high",
                "GUARDED": "medium",
            }
            severity = sev_map.get(risk_level, "medium")
            deterministic_id = f"INC-QFC-{self.session_id}"
            ticket = incident_manager.create_incident(
                incident_id=deterministic_id,
                severity=severity,
                confidence=float((self.triage or {}).get("confidence", 0.0)),
                affected_endpoints=[socket.gethostname()],
                evidence_ref={
                    "session_id": self.session_id,
                    "directory": self.directory,
                    "features": self.features,
                    "signals_available": self.signals_available,
                    "pre_existing_scan": self.pre_existing_scan,
                },
                investigation_summary={
                    "source": "quick_folder_check",
                    "triage": self.triage,
                    "classification_basis": self.classification_basis,
                },
                runbook_execution=self.rulebook or {},
                ransomware_type=(self.triage or {}).get("canonical_type") or (self.triage or {}).get("ransomware_type"),
            )
            return ticket.get("incident_id")
        except Exception as err:
            logger.warning("Opt-in quick check incident creation failed: %s", err)
            return None

    def _persist_session_record(self, record: dict) -> None:
        """Persist quick check result tagged with source = 'quick_folder_check' in MySQL."""
        prediction = record.get("prediction", {})
        risk = record.get("risk_decision", {})
        alert = record.get("alert", {})

        if not prediction.get("performed"):
            return

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            final_risk_score = int(round(float(risk.get("risk_score", 0.0))))

            cursor.execute(
                """
                INSERT INTO predictions
                (prediction, confidence, risk_score, model_name, model_version, evidence_json, timestamp)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    prediction.get("classification", prediction.get("prediction", "SAFE")),
                    float(prediction.get("confidence", 0.0)),
                    final_risk_score,
                    prediction.get("model", "RandomForestClassifier"),
                    prediction.get("version", "1.0.0"),
                    json.dumps({**record, "source": "quick_folder_check", "session_id": self.session_id}, default=str),
                    datetime.now(timezone.utc),
                ),
            )
            prediction_id = cursor.lastrowid

            if alert.get("performed"):
                cursor.execute(
                    """
                    INSERT INTO alerts
                    (alert_id, prediction_id, severity, risk_level, risk_score,
                     decision, title, message, recommended_action,
                     response_json, reasons_json, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        alert.get("alert_id"),
                        prediction_id,
                        alert.get("severity", "INFO"),
                        alert.get("risk_level", "LOW"),
                        final_risk_score,
                        alert.get("decision", "NO_RANSOMWARE_DECISION"),
                        alert.get("title", f"Quick Check Alert: {self.directory}"),
                        alert.get("message", alert.get("message", "")),
                        alert.get("recommended_action", "RECORD"),
                        json.dumps(alert.get("response", {}), default=str),
                        json.dumps(alert.get("reasons", []), default=str),
                        datetime.now(timezone.utc),
                    ),
                )

            conn.commit()
            cursor.close()
            conn.close()
        except Exception as err:
            logger.debug("Quick check DB insert skipped: %s", err)

    def _emit_status(self) -> None:
        payload = self.to_dict()
        try:
            socketio.emit("quick_folder_check_update", payload)
        except Exception as err:
            logger.debug("Socket emit quick_folder_check_update failed: %s", err)

    def to_dict(self) -> dict:
        with self.lock:
            res = {
                "session_id": self.session_id,
                "directory": self.directory,
                "status": self.status,
                "duration_seconds": self.duration_seconds,
                "started_at": self.started_at,
                "completed_at": self.completed_at,
                "events_observed": self.events_observed,
                "feature_count": self.feature_count,
                "features": self.features,
                "signals_available": self.signals_available,
                "classification_basis": self.classification_basis,
                "pre_existing_scan": self.pre_existing_scan,
                "source": "quick_folder_check",
            }
            if self.prediction:
                res["prediction"] = self.prediction
            if self.risk_decision:
                res["risk_decision"] = self.risk_decision
            if self.alert:
                res["alert"] = self.alert
            if self.triage:
                res["triage"] = self.triage
            if self.rulebook:
                latest_rb = rulebook_executor.get_execution(self.session_id)
                res["rulebook"] = latest_rb or self.rulebook
            if self.incident_id:
                res["incident_id"] = self.incident_id
            if self.error:
                res["error"] = self.error
            return res


class QuickCheckManager:
    """Manages active and historical folder check sessions."""

    def __init__(self) -> None:
        self.sessions: Dict[str, FolderCheckSession] = {}
        self.lock = threading.Lock()

    def start_session(self, directory: str, duration_seconds: float = DEFAULT_OBSERVATION_SECONDS) -> tuple[bool, dict]:
        valid, resolved, err_msg = validate_check_directory(directory)
        if not valid:
            return False, {"error": err_msg}

        dur = max(MIN_OBSERVATION_SECONDS, min(float(duration_seconds), MAX_OBSERVATION_SECONDS))
        session_id = f"qfc-{uuid.uuid4().hex[:12]}"
        session = FolderCheckSession(session_id=session_id, directory=resolved, duration_seconds=dur)

        with self.lock:
            self.sessions[session_id] = session

        session.start()
        return True, session.to_dict()

    def get_session(self, session_id: str) -> Optional[dict]:
        with self.lock:
            session = self.sessions.get(session_id)
        if session:
            return session.to_dict()
        return None


quick_check_manager = QuickCheckManager()


# =====================================================================
# STATIC FILE INSPECTION SERVICE
# =====================================================================

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".crypto", ".enc", ".crypted", ".locky", ".cerber",
    ".cryptolocker", ".wannacry", ".wnry", ".wcry", ".zepto",
    ".odin", ".aesir", ".thor", ".zzzzz", ".osiris", ".payme",
    ".ransom", ".rnsmwr", ".crypt"
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".bat", ".cmd", ".vbs", ".ps1", ".scr", ".pif", ".com"
}


def scan_pre_existing_indicators(
    directory: str,
    max_files: Optional[int] = None,
    max_bytes_per_file: int = DEFAULT_FOLDER_SCAN_MAX_BYTES,
    time_budget_seconds: float = DEFAULT_FOLDER_SCAN_TIME_BUDGET,
) -> Dict[str, Any]:
    """
    Bounded read-only static scan of pre-existing files in `directory`.
    Never writes, renames, deletes, or quarantines files.
    """
    try:
        file_limit = int(
            max_files
            if max_files is not None
            else os.getenv("ARGUS_FOLDER_SCAN_MAX_FILES", DEFAULT_FOLDER_SCAN_MAX_FILES)
        )
    except Exception:
        file_limit = DEFAULT_FOLDER_SCAN_MAX_FILES
    file_limit = max(1, file_limit)

    started = time.monotonic()
    files_scanned = 0
    high_entropy_count = 0
    suspicious_ext_count = 0
    ransom_note_count = 0
    total_entropy = 0.0
    max_entropy = 0.0
    sample_findings: list[dict[str, Any]] = []
    truncated = False
    truncation_reason: Optional[str] = None

    for root, _dirs, files in os.walk(directory):
        for fname in files:
            if files_scanned >= file_limit:
                truncated = True
                truncation_reason = "max_files"
                break
            if (time.monotonic() - started) >= time_budget_seconds:
                truncated = True
                truncation_reason = "time_budget"
                break

            fpath = os.path.join(root, fname)
            lower_name = fname.lower()
            ext = os.path.splitext(lower_name)[1]
            is_susp_ext = ext in SUSPICIOUS_EXTENSIONS
            is_note = any(m in lower_name for m in RANSOM_NOTE_MARKERS)

            entropy = 0.0
            try:
                with open(fpath, "rb") as fh:
                    chunk = fh.read(max_bytes_per_file)
                entropy = float(calculate_entropy(chunk)) if chunk else 0.0
            except Exception:
                entropy = 0.0

            files_scanned += 1
            total_entropy += entropy
            if entropy > max_entropy:
                max_entropy = entropy

            is_high_ent = entropy >= 7.2
            if is_susp_ext:
                suspicious_ext_count += 1
            if is_note:
                ransom_note_count += 1
            if is_high_ent:
                high_entropy_count += 1

            if (is_susp_ext or is_note or is_high_ent) and len(sample_findings) < 25:
                sample_findings.append(
                    {
                        "file": fname,
                        "extension": ext,
                        "entropy": round(entropy, 3),
                        "suspicious_extension": is_susp_ext,
                        "ransom_note_match": is_note,
                        "high_entropy": is_high_ent,
                    }
                )
        if truncated:
            break

    has_indicators = suspicious_ext_count > 0 or ransom_note_count > 0 or high_entropy_count >= 3
    return {
        "performed": True,
        "files_scanned": files_scanned,
        "high_entropy_files": high_entropy_count,
        "suspicious_extension_files": suspicious_ext_count,
        "ransom_note_matches": ransom_note_count,
        "sample_findings": sample_findings,
        "max_entropy": round(max_entropy, 4),
        "avg_entropy": round(total_entropy / files_scanned, 4) if files_scanned else 0.0,
        "truncated": truncated,
        "truncation_reason": truncation_reason,
        "max_files_limit": file_limit,
        "max_bytes_per_file": max_bytes_per_file,
        "time_budget_seconds": time_budget_seconds,
        "verdict_tag": "PRE_EXISTING_INDICATORS" if has_indicators else "NONE",
    }


def inspect_static_file(file_bytes: bytes, original_filename: str) -> dict:
    """
    Perform safe, isolated static inspection of a single uploaded file.
    NEVER EXECUTES OR LAUNCHES THE FILE.
    """
    if not file_bytes:
        file_bytes = b""

    size_bytes = len(file_bytes)
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    entropy = round(calculate_entropy(file_bytes), 2)

    clean_name = os.path.basename(original_filename or "unnamed_file")
    ext = os.path.splitext(clean_name)[1].lower()

    is_suspicious_ext = ext in SUSPICIOUS_EXTENSIONS
    is_executable = ext in EXECUTABLE_EXTENSIONS

    # Conservative, documented static assessment rules
    if is_suspicious_ext:
        assessment = "KNOWN_RANSOMWARE_EXTENSION"
        risk_indication = "HIGH"
    elif entropy >= 7.6:
        assessment = "HIGH_ENTROPY_FILE"
        risk_indication = "GUARDED"
    elif is_executable and entropy >= 7.0:
        assessment = "PACKED_OR_ENCRYPTED_EXECUTABLE"
        risk_indication = "GUARDED"
    elif is_executable:
        assessment = "EXECUTABLE_BINARY"
        risk_indication = "LOW"
    else:
        assessment = "NORMAL_STATIC_PROFILE"
        risk_indication = "LOW"

    return {
        "inspection_type": "STATIC_FILE_INSPECTION",
        "filename": clean_name,
        "extension": ext,
        "size_bytes": size_bytes,
        "sha256": sha256_hash,
        "entropy": entropy,
        "static_assessment": assessment,
        "risk_indication": risk_indication,
        "is_suspicious_extension": is_suspicious_ext,
        "is_executable": is_executable,
        "behavioral_ml_performed": False,
        "reason": (
            "Single-file static inspection does not provide the 33 behavioral "
            "features required by the live ransomware classifier. "
            "Static analysis measures entropy, hash, and extension characteristics safely without execution."
        ),
        "inspected_at": datetime.now(timezone.utc).isoformat(),
        "source": "static_file_inspection",
    }
