"""
Live backend monitoring service.

Production path:
    Watchdog -> Layer 2 BehavioralWindow -> Layer 6C ->
    locked Layer 3 -> Layer 4 -> Layer 5 -> MySQL + Socket.IO
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock, RLock

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

try:
    from backend.database import get_db_connection
    from backend.socket_events import (
        broadcast_filesystem_event,
        broadcast_prediction_event,
        broadcast_threat_alert,
        broadcast_status_change,
    )
except ImportError:
    from database import get_db_connection
    from socket_events import (
        broadcast_filesystem_event,
        broadcast_prediction_event,
        broadcast_threat_alert,
        broadcast_status_change,
    )

from ml_model.monitoring.behavioral_window import BehavioralWindow
from ml_model.monitoring.unified_telemetry import UnifiedTelemetry

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MONITOR_DIR = PROJECT_ROOT / "monitoring" / "test_folder"
DEFAULT_MONITOR_DIR.mkdir(parents=True, exist_ok=True)
SETTINGS_FILE = PROJECT_ROOT / "monitoring" / "settings.json"
WINDOW_SECONDS = 30.0


def _resolve_settings_file() -> Path:
    """Resolve settings persistence path (env override for test/portable isolation)."""
    override = os.getenv("ARGUS_SETTINGS_PATH", "").strip()
    if override:
        return Path(override)
    return SETTINGS_FILE


def validate_monitored_directory(candidate: str | None) -> tuple[bool, str, str | None]:
    """
    Validate that candidate is a valid, existing, accessible directory
    and not a forbidden system root.
    Returns: (is_valid, resolved_or_original_path, error_message)
    """
    if not candidate or not str(candidate).strip():
        return False, "", "Directory path cannot be empty."

    candidate_str = str(candidate).strip()
    try:
        resolved = Path(candidate_str).resolve()
    except Exception as err:
        return False, candidate_str, f"Invalid path syntax: {err}"

    resolved_str = str(resolved)
    norm_upper = resolved_str.upper()

    # Forbidden system roots and sensitive OS locations
    forbidden = {"C:\\", "C:", "/", "\\", "C:\\WINDOWS", "C:\\WINDOWS\\SYSTEM32"}
    if norm_upper in forbidden or norm_upper.startswith("C:\\WINDOWS\\") or norm_upper == "C:\\PROGRAM FILES":
        return False, resolved_str, f"Target directory '{resolved_str}' is a protected system location and cannot be monitored."

    if not resolved.exists():
        return False, resolved_str, f"Target directory '{resolved_str}' does not exist."

    if not resolved.is_dir():
        return False, resolved_str, f"Target path '{resolved_str}' is not a directory."

    if not os.access(resolved_str, os.R_OK):
        return False, resolved_str, f"Target directory '{resolved_str}' is not accessible/readable."

    return True, resolved_str, None


def get_iso_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_get_file_size(file_path: str) -> int:
    try:
        if os.path.exists(file_path) and os.path.isfile(file_path):
            return os.path.getsize(file_path)
    except Exception:
        pass
    return 0


class NormalizedEventHandler(FileSystemEventHandler):
    def __init__(self, monitor_service: "SystemMonitorService") -> None:
        super().__init__()
        self.monitor = monitor_service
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

        raw_type = event_type.upper()
        norm_type = "RENAMED" if raw_type in ("MOVED", "RENAMED") else raw_type

        file_path = str(dest_path or src_path)
        excludes_raw = os.getenv("ARGUS_MONITOR_EXCLUDES", "node_modules,.git,__pycache__")
        excludes = [x.strip().lower() for x in excludes_raw.split(",") if x.strip()]
        if any(ex in file_path.lower() for ex in excludes):
            return

        file_name = os.path.basename(file_path)
        file_size = 0 if norm_type == "DELETED" else safe_get_file_size(file_path)

        source_path_val = str(src_path) if src_path else None
        dest_path_val = str(dest_path) if dest_path else None

        event_record = {
            "id": f"evt-{int(now * 1000)}-{len(self.monitor.events_buffer) + 1}",
            "file_name": file_name,
            "file_path": file_path,
            "file": file_name,
            "path": file_path,
            "event_type": norm_type,
            "type": norm_type,
            "source_path": source_path_val,
            "src_path": source_path_val,
            "source": source_path_val,
            "destination_path": dest_path_val,
            "dest_path": dest_path_val,
            "destination": dest_path_val,
            "file_size": file_size,
            "risk_score": self.monitor.latest_risk_score,
            "risk": "safe" if self.monitor.latest_risk_score < 50 else "suspicious",
            "prediction": self.monitor.latest_classification or "SAFE",
            "confidence": self.monitor.latest_prediction.get("confidence", 0.0) if isinstance(self.monitor.latest_prediction, dict) else 0.0,
            "risk_level": self.monitor.latest_risk_level or "LOW",
            "layer": "layer2",
            "monitored_root": self.monitor._find_root_for_path(file_path),
            "status": "processed",
            "timestamp": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        }
        self.monitor.record_event(event_record, timestamp=now)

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


class SystemMonitorService:
    def __init__(self, max_buffer_size: int = 500, auto_collect_evidence: bool = True) -> None:
        self.lock = Lock()
        self.window_lock = RLock()
        self.observer: Observer | None = None
        self.observers: list[tuple[str, Observer]] = []
        self.monitored_directory = ""
        self.monitored_directories: list[str] = []
        self.is_running = False
        self.start_time: float | None = None
        self.events_buffer = deque(maxlen=max_buffer_size)
        self.network_events = deque(maxlen=200)
        self.event_counts = {"CREATED": 0, "MODIFIED": 0, "DELETED": 0, "RENAMED": 0}
        self.settings = {
            "monitoring_enabled": False,
            "monitored_directories": [],
            "recent_monitored_directories": [],
            "detection_sensitivity": "BALANCED",
            "notification_preference": "ALL",
            "response_mode": "DETECT_ALERT_LOG_REPORT",
        }
        self.behavioral_window: BehavioralWindow | None = None
        self.auto_collect_evidence = auto_collect_evidence
        self._stage2_cooldown_seconds = 30.0
        self._last_stage2_trigger: dict[str, float] = {}
        self.latest_evidence_bundle: dict | None = None
        self.latest_triage: dict | None = None
        self.latest_rulebook: dict | None = None
        self.window_started_at: float | None = None
        self.window_event_count = 0
        self.current_window_log_ids: list[int] = []
        self.latest_prediction: dict = {}
        self.latest_risk_decision: dict = {}
        self.latest_alert: dict = {}
        self.latest_risk_score: float = 0.0
        self.latest_risk_level = "LOW"
        self.latest_classification = "SAFE"
        self.latest_prediction_id: int | None = None
        self.window_thread: threading.Thread | None = None
        self.stop_event = Event()
        self.started_event = Event()
        self.handler = NormalizedEventHandler(self)
        try:
            try:
                from backend.services.decoy_manager import DecoyManager
            except ImportError:
                from services.decoy_manager import DecoyManager
            self.decoy_manager = DecoyManager()
        except Exception as err:
            logger.debug("DecoyManager initialization skipped: %s", err)
            self.decoy_manager = None
        try:
            try:
                from backend.network_monitor import NetworkMonitor
            except ImportError:
                from network_monitor import NetworkMonitor
            self.network_monitor = NetworkMonitor(on_events=self._record_network_events)
        except Exception as err:
            logger.debug("NetworkMonitor initialization skipped: %s", err)
            self.network_monitor = None
        self._load_persisted_settings()

    @property
    def is_monitoring(self) -> bool:
        return self.is_running

    @property
    def is_ready(self) -> bool:
        return bool(
            self.is_running
            and self.started_event.is_set()
            and self.observer is not None
            and self.observer.is_alive()
        )

    def _load_persisted_settings(self) -> None:
        """Load persisted settings from configured settings file if available."""
        try:
            settings_path = _resolve_settings_file()
            if settings_path.exists():
                with open(settings_path, "r", encoding="utf-8") as f:
                    stored = json.load(f)
                if isinstance(stored, dict):
                    if "detection_sensitivity" in stored:
                        self.settings["detection_sensitivity"] = stored["detection_sensitivity"]
                    if "notification_preference" in stored:
                        self.settings["notification_preference"] = stored["notification_preference"]
                    if "response_mode" in stored:
                        self.settings["response_mode"] = stored["response_mode"]
                    
                    recent = []
                    if "recent_monitored_directories" in stored and isinstance(stored["recent_monitored_directories"], list):
                        for item in stored["recent_monitored_directories"]:
                            v, r, _ = validate_monitored_directory(item)
                            if v and r not in recent:
                                recent.append(r)

                    if "monitored_directories" in stored and isinstance(stored["monitored_directories"], list) and stored["monitored_directories"]:
                        cand = stored["monitored_directories"][0]
                        valid, resolved, _ = validate_monitored_directory(cand)
                        if valid:
                            self.monitored_directory = resolved
                            self.settings["monitored_directories"] = [resolved]
                            if resolved in recent:
                                recent.remove(resolved)
                            recent.insert(0, resolved)
                        else:
                            self.monitored_directory = ""
                            self.settings["monitored_directories"] = []
                    else:
                        self.monitored_directory = ""
                        self.settings["monitored_directories"] = []

                    self.settings["recent_monitored_directories"] = recent[:5]
        except Exception as err:
            logger.debug("Could not load persisted settings: %s", err)

    def _save_persisted_settings(self) -> None:
        """Save settings to configured settings file for persistence across restarts."""
        try:
            settings_path = _resolve_settings_file()
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            recent = list(self.settings.get("recent_monitored_directories", []))
            if self.monitored_directory:
                if self.monitored_directory in recent:
                    recent.remove(self.monitored_directory)
                recent.insert(0, self.monitored_directory)
            self.settings["recent_monitored_directories"] = recent[:5]

            with open(settings_path, "w", encoding="utf-8") as f:
                json.dump({
                    "detection_sensitivity": self.settings.get("detection_sensitivity", "BALANCED"),
                    "notification_preference": self.settings.get("notification_preference", "ALL"),
                    "monitored_directories": [self.monitored_directory] if self.monitored_directory else [],
                    "recent_monitored_directories": self.settings.get("recent_monitored_directories", []),
                    "response_mode": self.settings.get("response_mode", "DETECT_ALERT_LOG_REPORT"),
                }, f, indent=2)
        except Exception as err:
            logger.debug("Could not persist settings: %s", err)

    def get_settings(self) -> dict:
        with self.lock:
            result = dict(self.settings)
            result["monitoring_enabled"] = self.is_running
            result["monitored_directories"] = [self.monitored_directory] if self.monitored_directory else []
            recent = list(self.settings.get("recent_monitored_directories", []))
            if self.monitored_directory:
                if self.monitored_directory in recent:
                    recent.remove(self.monitored_directory)
                recent.insert(0, self.monitored_directory)
            result["recent_monitored_directories"] = recent[:5]
            return result


    def update_settings(self, new_settings: dict) -> dict:
        if not isinstance(new_settings, dict):
            return self.get_settings()

        dir_changed = False
        old_dir = self.monitored_directory
        new_dir = None
        validation_error = None

        with self.lock:
            if "detection_sensitivity" in new_settings:
                value = str(new_settings["detection_sensitivity"]).upper()
                if value in {"LOW", "BALANCED", "HIGH"}:
                    self.settings["detection_sensitivity"] = value
            if "notification_preference" in new_settings:
                value = str(new_settings["notification_preference"]).upper()
                if value in {"ALL", "ALERTS_ONLY", "NONE"}:
                    self.settings["notification_preference"] = value
            if "monitored_directories" in new_settings:
                dirs = new_settings["monitored_directories"]
                if isinstance(dirs, list) and dirs:
                    candidate = str(dirs[0])
                    valid, resolved, err_msg = validate_monitored_directory(candidate)
                    if not valid:
                        validation_error = err_msg
                    elif resolved != self.monitored_directory:
                        dir_changed = True
                        new_dir = resolved

        if validation_error is not None:
            res = self.get_settings()
            res["error"] = validation_error
            return res

        if dir_changed and new_dir:
            self.set_monitored_directory(new_dir)
        else:
            self._save_persisted_settings()

        enable = new_settings.get("monitoring_enabled")
        if enable is True and not self.is_running:
            self.start()
        elif enable is False and self.is_running:
            self.stop()
        return self.get_settings()

    def set_monitored_directory(self, new_directory: str) -> dict:
        """
        Dynamically update the continuously monitored directory.
        If monitoring is active:
          1. Safely stops the current Watchdog Observer
          2. Finalizes/closes the current window appropriately
          3. Updates configured monitored directory
          4. Creates a new BehavioralWindow
          5. Starts Watchdog on the new directory
          6. Preserves normal prediction/risk/alert behavior
        """
        valid, resolved, err_msg = validate_monitored_directory(new_directory)
        if not valid:
            return {
                "status": "error",
                "error": err_msg,
                "monitored_directory": self.monitored_directory,
                "active": self.is_running,
            }

        with self.lock:
            previous_directory = self.monitored_directory
            was_running = self.is_running

        if was_running:
            # Safely stop current observer and finalize current window
            self.stop()

        with self.lock:
            self.monitored_directory = resolved
            self.settings["monitored_directories"] = [resolved]
            
            # Update history: move new resolved to front, deduplicate, limit to 5
            existing_recent = list(self.settings.get("recent_monitored_directories", []))
            if resolved in existing_recent:
                existing_recent.remove(resolved)
            existing_recent.insert(0, resolved)
            self.settings["recent_monitored_directories"] = existing_recent[:5]
            
            self._save_persisted_settings()

        if was_running:
            # Restart observer on new directory with fresh window
            self.start(directory=resolved)

        logger.info(
            "Continuous monitored directory updated from '%s' to '%s' (active=%s)",
            previous_directory, resolved, self.is_running
        )

        return {
            "status": "updated",
            "previous_directory": previous_directory,
            "monitored_directory": resolved,
            "recent_monitored_directories": self.settings["recent_monitored_directories"],
            "active": self.is_running,
        }


    def _new_window(self) -> None:
        with self.window_lock:
            self.behavioral_window = BehavioralWindow(duration_seconds=WINDOW_SECONDS)
            self.behavioral_window.start()
            self.window_started_at = time.time()
            self.window_event_count = 0
            self.current_window_log_ids = []

    def _collect_layer6a_signals(self) -> dict:
        """Populate Layer 6A (process/VSS) runtime signals without touching ml_model/."""
        vssadmin_detected = False
        vss_activity_detected = False
        suspicious_process_activity = False
        try:
            import psutil
            for proc in psutil.process_iter(["name", "exe", "cmdline"]):
                try:
                    name = (proc.info.get("name") or "").lower()
                    exe = (proc.info.get("exe") or "").lower()
                    cmd = " ".join(proc.info.get("cmdline") or []).lower()
                    if "vssadmin" in name or "vssadmin" in cmd:
                        vssadmin_detected = True
                        vss_activity_detected = True
                    if any(t in cmd for t in ("wbadmin", "bcdedit", "shadowcopy")):
                        vss_activity_detected = True
                    if exe and any(m in exe for m in ("\\temp\\", "\\appdata\\local\\temp\\")):
                        suspicious_process_activity = True
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception:
            pass
        return {
            "vssadmin_detected": vssadmin_detected,
            "vss_activity_detected": vss_activity_detected,
            "suspicious_process_activity": suspicious_process_activity,
        }

    def _collect_layer6b_signals(self, layer2_result: dict) -> dict:
        """Populate Layer 6B (honeypot/decoy) signals from recent monitored events."""
        decoy_markers = ("canary", "decoy", "honeypot", "_rg_decoy")
        recent = list(self.events_buffer)[-50:]
        decoy_hits = []
        for ev in recent:
            fp = str(ev.get("file_path", "") or ev.get("path", ""))
            src = str(ev.get("source_path", "") or "")
            is_marker = any(m in fp.lower() or m in src.lower() for m in decoy_markers)
            is_manifest = bool(self.decoy_manager and (self.decoy_manager.is_decoy_path(fp) or self.decoy_manager.is_decoy_path(src)))
            if is_marker or is_manifest:
                decoy_hits.append(ev)

        return {
            "suspicious_activity": len(decoy_hits) > 0,
            "honeypot_activity_detected": len(decoy_hits) > 0,
            "events_observed": len(decoy_hits),
            "files_modified": sum(1 for e in decoy_hits if str(e.get("event_type", "")).lower() == "modified"),
            "files_renamed": sum(1 for e in decoy_hits if str(e.get("event_type", "")).lower() in ("moved", "renamed")),
            "files_deleted": sum(1 for e in decoy_hits if str(e.get("event_type", "")).lower() == "deleted"),
        }

    def _trigger_stage2_evidence_async(self, record: dict) -> None:
        """Non-blocking Stage 1 -> Stage 2 trigger with cooldown deduplication."""
        if not self.auto_collect_evidence:
            return
        pred = record.get("prediction", {})
        alert = record.get("alert", {})
        classification = str(pred.get("classification", "")).upper()
        severity = str(alert.get("severity", "")).upper()
        if classification != "RANSOMWARE" and severity not in ("ALERT", "CRITICAL", "HIGH"):
            return

        dedup_key = f"{self.monitored_directory}:{classification}:{severity}"
        now = time.time()
        last_ts = self._last_stage2_trigger.get(dedup_key, 0.0)
        if now - last_ts < self._stage2_cooldown_seconds:
            return
        self._last_stage2_trigger[dedup_key] = now

        def _worker() -> None:
            try:
                try:
                    from backend.evidence_collector import evidence_collector
                    from backend.socket_events import socketio
                except ImportError:
                    from evidence_collector import evidence_collector
                    from socket_events import socketio
                bundle = evidence_collector.collect_evidence_bundle(
                    filesystem_events=list(self.events_buffer)[-50:],
                    trigger_event={"classification": classification, "severity": severity},
                )
                self.latest_evidence_bundle = bundle
                socketio.emit("stage2_evidence_collected", {
                    "sha256_integrity_hash": bundle.get("sha256_integrity_hash"),
                    "collected_at": bundle.get("collected_at"),
                })
                try:
                    from backend.services.soar_outbox import soar_outbox
                except ImportError:
                    from services.soar_outbox import soar_outbox
                soar_outbox.enqueue_alert(
                    {
                        "directory": self.monitored_directory,
                        "classification": classification,
                        "severity": severity,
                        "evidence_bundle": bundle,
                        "filesystem_events": list(self.events_buffer)[-50:],
                        "trigger_event": {"classification": classification, "severity": severity},
                    },
                    process_async=True,
                )
            except Exception as err:
                logger.warning("Async Stage 2 evidence collection failed: %s", err)

        threading.Thread(target=_worker, daemon=True, name="Stage2EvidenceTrigger").start()

    def _finalize_window(self) -> dict | None:
        """
        Finalize the currently active Layer-2 BehavioralWindow.

        Empty windows are valid monitoring windows, but they must not
        generate Layer-3/4/5 detections. Only windows containing real
        Watchdog filesystem activity are forwarded into the ML pipeline.
        """
        with self.window_lock:
            window = self.behavioral_window

            if window is None or not window.is_active:
                return None

            try:
                result = window.finalize()
            except Exception as err:
                logger.exception("Failed to finalize Layer-2 window: %s", err)
                return None

            # Snapshot all state that belongs to this exact completed window
            # before another window can be created.
            window_log_ids = list(self.current_window_log_ids)

            self.behavioral_window = None
            self.window_started_at = None
            self.window_event_count = 0
            self.current_window_log_ids = []

        events_observed = int(result.get("events_observed", 0) or 0)

        # Do not allow an idle/empty window to replace the latest real
        # detection with a meaningless zero-feature prediction.
        if events_observed <= 0:
            logger.debug(
                "Layer-2 window finalized with 0 filesystem events; "
                "skipping Layer 3/4/5."
            )
            return {
                "status": "empty_window",
                "prediction_skipped": True,
                "events_observed": 0,
                "layer2": result,
            }

        logger.info(
            "Layer-2 window finalized with %s real filesystem events.",
            events_observed,
        )

        try:
            telemetry = UnifiedTelemetry(
                jsonl_path=(
                    PROJECT_ROOT
                    / "ml_model"
                    / "monitoring"
                    / "logs"
                    / "unified_telemetry"
                    / "unified_telemetry.jsonl"
                ),
                auto_prediction=True,
                auto_risk_decision=True,
                auto_alert=True,
                alert_jsonl_path=(
                    PROJECT_ROOT
                    / "ml_model"
                    / "monitoring"
                    / "logs"
                    / "alerts"
                    / "alerts.jsonl"
                ),
            )

            layer6a = self._collect_layer6a_signals()
            layer6b = self._collect_layer6b_signals(result)
            record = telemetry.build_and_save_record(
                layer2=result,
                layer6a=layer6a,
                layer6b=layer6b,
                extra={
                    "monitored_directory": self.monitored_directory,
                    "window_event_count": events_observed,
                    "window_log_ids": window_log_ids,
                },
            )

            self._persist_detection(
                record,
                window_log_ids=window_log_ids,
            )
            self._publish_detection(record)
            self._trigger_stage2_evidence_async(record)
            return record

        except Exception as err:
            logger.exception("Layer 3/4/5 integration error: %s", err)
            return None

    def _persist_detection(
        self,
        record: dict,
        window_log_ids: list[int] | None = None,
    ) -> None:
        prediction = record.get("prediction", {})
        risk = record.get("risk_decision", {})
        alert = record.get("alert", {})

        if not prediction.get("performed"):
            return

        # These IDs belong only to the BehavioralWindow that produced this
        # prediction. Never use IDs from a later window.
        window_log_ids = list(window_log_ids or [])

        # Link the prediction to the latest filesystem event from this exact
        # completed window.
        monitoring_log_id = window_log_ids[-1] if window_log_ids else None

        try:
            conn = get_db_connection()
            cursor = conn.cursor()

            final_risk_score = int(round(float(risk.get("risk_score", 0.0))))

            if window_log_ids:
                placeholders = ",".join(["%s"] * len(window_log_ids))
                cursor.execute(
                    f"""
                    UPDATE monitoring_logs
                    SET risk_score=%s, status=%s
                    WHERE id IN ({placeholders})
                    """,
                    tuple([
                        final_risk_score,
                        "processed",
                        *window_log_ids,
                    ]),
                )

            cursor.execute(
                """
                INSERT INTO predictions
                (monitoring_log_id, prediction, confidence, risk_score,
                 model_name, model_version, evidence_json, timestamp)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    monitoring_log_id,
                    prediction.get(
                        "classification",
                        prediction.get("prediction", "SAFE"),
                    ),
                    float(prediction.get("confidence", 0.0)),
                    final_risk_score,
                    prediction.get("model", "RandomForestClassifier"),
                    prediction.get("version", "1.0.0"),
                    json.dumps(record, default=str),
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
                        int(round(float(alert.get("risk_score", 0)))),
                        alert.get("decision", "NO_RANSOMWARE_DECISION"),
                        alert.get("title", ""),
                        alert.get("message", ""),
                        alert.get("recommended_action", "RECORD"),
                        json.dumps(alert.get("response", {}), default=str),
                        json.dumps(alert.get("reasons", []), default=str),
                        datetime.now(timezone.utc),
                    ),
                )

            conn.commit()
            cursor.close()
            conn.close()

            self.latest_prediction_id = prediction_id

        except Exception as err:
            logger.warning(
                "Failed persisting Layer 3/4/5 detection: %s",
                err,
            )

    def _publish_detection(self, record: dict) -> None:
        prediction = record.get("prediction", {})
        risk = record.get("risk_decision", {})
        alert = record.get("alert", {})
        self.latest_prediction = prediction
        self.latest_risk_decision = risk
        self.latest_alert = alert
        if prediction.get("performed") is False or prediction.get("error"):
            self.latest_classification = "MODEL_ERROR"
            self.latest_risk_score = 0.0
            self.latest_risk_level = "DETECTION_UNAVAILABLE"
        else:
            self.latest_classification = prediction.get("classification", "MODEL_ERROR")
            self.latest_risk_score = float(risk.get("risk_score", 0.0))
            self.latest_risk_level = risk.get("risk_level", "DETECTION_UNAVAILABLE")

        triage_data = None
        rulebook_data = None
        if str(self.latest_classification).upper() == "RANSOMWARE" or str(self.latest_risk_level).upper() in ("GUARDED", "HIGH", "CRITICAL"):
            try:
                try:
                    from backend.triage_engine import classify_ransomware_type
                    from backend.rulebook_engine import get_rulebook_for_type
                except ImportError:
                    from triage_engine import classify_ransomware_type
                    from rulebook_engine import get_rulebook_for_type
                feats = record.get("layer2", {}).get("features", {})
                triage_data = classify_ransomware_type(
                    features=feats,
                    evidence_bundle=self.latest_evidence_bundle,
                    alert=alert,
                )
                rulebook_data = get_rulebook_for_type(triage_data["ransomware_type"])
                record["triage"] = triage_data
                record["rulebook"] = rulebook_data
            except Exception as err:
                logger.debug("Live triage skipped: %s", err)

        self.latest_triage = triage_data
        self.latest_rulebook = rulebook_data

        triage_fields = {
            "ransomware_type": triage_data.get("ransomware_type") if triage_data else None,
            "triage_confidence": triage_data.get("confidence") if triage_data else None,
            "matched_indicators": triage_data.get("matched_indicators", []) if triage_data else [],
            "triage": triage_data,
            "rulebook": rulebook_data,
        }

        broadcast_prediction_event({
            **prediction,
            **triage_fields,
            "risk_score": risk.get("risk_score", 0),
            "risk_level": risk.get("risk_level", "LOW"),
            "decision": risk.get("decision"),
            "ransomware_probability": prediction.get("ransomware_probability"),
            "benign_probability": prediction.get("benign_probability"),
            "model_accuracy": 98.45,
            "model_version": prediction.get("version", "1.0.0"),
            "created_at": record.get("timestamp"),
        })

        if alert.get("performed"):
            broadcast_threat_alert({
                **alert,
                **triage_fields,
                "prediction": prediction.get("classification"),
                "confidence": prediction.get("confidence"),
                "ransomware_probability": prediction.get("ransomware_probability"),
                "created_at": record.get("timestamp"),
            })

    def _window_worker(self) -> None:
        """
        Finalize Layer-2 windows when they expire.

        Eventful windows are forwarded to Layer 3/4/5 and a new continuous
        monitoring window is started. Empty windows are finalized but do not
        produce predictions; after an empty window, record_event() creates the
        next window when real filesystem activity arrives.
        """
        while not self.stop_event.is_set():
            try:
                with self.window_lock:
                    active = (
                        self.behavioral_window is not None
                        and self.behavioral_window.is_active
                    )
                    expired = (
                        active
                        and self.behavioral_window.is_expired()
                    )

                if expired:
                    record = self._finalize_window()

                    if (
                        self.is_running
                        and record is not None
                        and not record.get("prediction_skipped", False)
                    ):
                        # Keep continuous 30-second monitoring after a real,
                        # eventful window. If this next window is idle it will
                        # simply be skipped when it expires.
                        self._new_window()

                time.sleep(0.25)

            except Exception as err:
                logger.exception("Layer-2 window worker error: %s", err)
                time.sleep(0.5)

    def _find_root_for_path(self, file_path: str) -> str:
        roots = self.monitored_directories or ([self.monitored_directory] if self.monitored_directory else [])
        norm = os.path.normcase(os.path.abspath(file_path))
        for r in roots:
            if norm.startswith(os.path.normcase(os.path.abspath(r))):
                return r
        return self.monitored_directory

    def start(self, directory: str | None = None, directories: list[str] | None = None) -> bool:
        with self.lock:
            if self.is_running and self.observer and self.observer.is_alive():
                return True
            raw_roots: list[str] = []
            if directories:
                raw_roots = [str(d).strip() for d in directories if str(d).strip()]
            elif directory:
                raw_roots = [str(directory).strip()]
            else:
                env_roots = os.getenv("ARGUS_MONITORED_DIRECTORIES", "").strip()
                if env_roots:
                    sep = ";" if ";" in env_roots else ","
                    raw_roots = [d.strip() for d in env_roots.split(sep) if d.strip()]
                elif self.monitored_directory:
                    raw_roots = [self.monitored_directory]

            if not raw_roots:
                logger.info("Watchdog monitoring start requested with no configured directory; remaining idle.")
                return False

            validated_roots: list[str] = []
            for cand in raw_roots:
                valid, resolved, err_msg = validate_monitored_directory(cand)
                if not valid:
                    logger.warning("Cannot start Watchdog monitoring on invalid directory '%s': %s", cand, err_msg)
                    return False
                if resolved not in validated_roots:
                    validated_roots.append(resolved)

            self.monitored_directories = validated_roots
            self.monitored_directory = validated_roots[0]
            if self.decoy_manager is not None:
                # Deploy decoys before starting Watchdog so initial creation isn't logged as attack activity
                self.decoy_manager.deploy(self.monitored_directory)
            self.events_buffer.clear()
            self.event_counts = {"CREATED": 0, "MODIFIED": 0, "DELETED": 0, "RENAMED": 0}
            self.latest_risk_score = 0.0
            self.latest_risk_level = "LOW"
            self.latest_classification = "SAFE"
            self.stop_event.clear()
            self.started_event.clear()
            self.observers = []
            for root_dir in validated_roots:
                obs = Observer()
                obs.schedule(self.handler, root_dir, recursive=True)
                obs.start()
                self.observers.append((root_dir, obs))
            self.observer = self.observers[0][1] if self.observers else None
            self.is_running = True
            self.start_time = time.time()
        self._new_window()
        self.window_thread = threading.Thread(target=self._window_worker, name="layer2-window-worker", daemon=True)
        self.window_thread.start()
        if self.network_monitor is not None:
            self.network_monitor.start()
        self.started_event.set()
        broadcast_status_change({"active": True, "status": "monitoring", "monitored_directory": self.monitored_directory})
        logger.info("Live Watchdog monitoring started: %s", self.monitored_directory)
        return True

    def stop(self) -> bool:
        with self.lock:
            was_running = self.is_running
            self.is_running = False
            self.started_event.clear()
            observers = list(self.observers)
            if self.observer and all(obs is not self.observer for _, obs in observers):
                observers.append((self.monitored_directory, self.observer))
            self.observers = []
            self.observer = None
        self.stop_event.set()
        for _, obs in observers:
            try:
                obs.stop()
                obs.join(timeout=2)
            except Exception:
                logger.exception("Error stopping Watchdog observer")
        if self.window_thread and self.window_thread.is_alive():
            self.window_thread.join(timeout=2)
        if was_running:
            self._finalize_window()
        if self.decoy_manager is not None:
            self.decoy_manager.cleanup()
        if self.network_monitor is not None:
            self.network_monitor.stop()
        broadcast_status_change({"active": False, "status": "idle", "monitored_directory": self.monitored_directory})
        return True

    def _record_network_events(self, events: list[dict]) -> None:
        """Append network delta events into dedicated network_events buffer (without touching 33-feature ML vector or FS buffer)."""
        with self.lock:
            for ev in events:
                self.network_events.appendleft(ev)

    def record_event(self, event_record: dict, timestamp: float | None = None) -> None:
        timestamp = timestamp or time.time()
        norm_type = str(event_record.get("event_type", "")).upper()
        bw_event_type = "MOVED" if norm_type in ("RENAMED", "MOVED") else norm_type

        with self.window_lock:
            if self.behavioral_window is None or not self.behavioral_window.is_active:
                if self.is_running:
                    self._new_window()
            if self.behavioral_window and self.behavioral_window.is_active:
                try:
                    self.behavioral_window.add_event(
                        event_type=bw_event_type,
                        file_path=event_record["file_path"],
                        timestamp=timestamp,
                    )
                    self.window_event_count += 1
                except RuntimeError:
                    pass

        with self.lock:
            self.events_buffer.appendleft(event_record)
            etype = "RENAMED" if norm_type in ("RENAMED", "MOVED") else norm_type
            if etype in self.event_counts:
                self.event_counts[etype] += 1

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO monitoring_logs
                (file_name, file_path, event_type, file_size, risk_score, layer, status, timestamp)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    event_record["file_name"],
                    event_record["file_path"],
                    event_record["event_type"],
                    event_record["file_size"],
                    int(round(self.latest_risk_score)),
                    "layer2",
                    "observed",
                    datetime.now(timezone.utc),
                ),
            )
            conn.commit()
            event_record["monitoring_log_id"] = cursor.lastrowid
            with self.window_lock:
                self.current_window_log_ids.append(int(cursor.lastrowid))
            cursor.close()
            conn.close()
        except Exception as err:
            logger.debug("Monitoring DB insert skipped: %s", err)

        broadcast_filesystem_event(event_record)

    def get_status(self) -> dict:
        with self.lock:
            uptime = int(time.time() - self.start_time) if self.is_running and self.start_time else 0
            latest_event = self.events_buffer[0] if self.events_buffer else None
            return {
                "source": "live",
                "demo": False,
                "host": os.getenv("COMPUTERNAME") or os.getenv("HOSTNAME") or "ENDPOINT-01",
                "status": "monitoring" if self.is_running else "idle",
                "active": self.is_running,
                "is_ready": self.is_ready,
                "honeypot_decoys_deployed": len(self.decoy_manager.deployed_paths) if self.decoy_manager else 0,
                "network_monitor": self.network_monitor.get_status() if self.network_monitor else {"running": False, "coverage": "unavailable"},
                "monitored_directory": self.monitored_directory,
                "uptime_seconds": uptime,
                "event_count": len(self.events_buffer),
                "total_events_observed": sum(self.event_counts.values()),
                "window_seconds": WINDOW_SECONDS,
                "window_started_at": datetime.fromtimestamp(self.window_started_at, timezone.utc).isoformat() if self.window_started_at else None,
                "latest_event": latest_event,
                "risk_score": round(self.latest_risk_score, 2),
                "confidence": self.latest_prediction.get("confidence"),
                "ransomware_probability": self.latest_prediction.get("ransomware_probability"),
                "stage": 3 if self.latest_risk_level in {"HIGH", "CRITICAL"} else 1 if self.latest_risk_level == "GUARDED" else 0,
                "classification": self.latest_classification,
                "risk_level": self.latest_risk_level,
                "latest_alert": self.latest_alert,
                "last_updated_at": get_iso_timestamp(),
            }

    def get_events(self, limit: int = 50) -> list:
        buffer_events = {}
        with self.lock:
            for b in self.events_buffer:
                fp = b.get("file_path") or b.get("path")
                if fp and fp not in buffer_events:
                    buffer_events[fp] = b

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT id, file_name, file_path, event_type, file_size, risk_score, layer, status, timestamp
                FROM monitoring_logs
                ORDER BY id DESC LIMIT %s
                """,
                (limit,),
            )
            rows = cursor.fetchall()
            cursor.close()
            conn.close()
            if rows:
                result = []
                for row in rows:
                    if isinstance(row, dict):
                        rid = row["id"]
                        fn = row["file_name"]
                        fp = row["file_path"]
                        raw_et = str(row["event_type"]).upper()
                        fs = row["file_size"]
                        rs = row["risk_score"]
                        ly = row["layer"]
                        st = row["status"]
                        ts = row["timestamp"]
                    else:
                        rid, fn, fp, raw_et, fs, rs, ly, st, ts = row

                    if str(raw_et).upper() in ("MOVED", "MOVE", "RENAMED", "RENAME"):
                        norm_type = "RENAMED"
                    elif str(raw_et).upper() in ("CREATED", "CREATE"):
                        norm_type = "CREATED"
                    elif str(raw_et).upper() in ("DELETED", "DELETE"):
                        norm_type = "DELETED"
                    else:
                        norm_type = "MODIFIED"

                    buf_match = buffer_events.get(fp, {})
                    src_path = buf_match.get("source_path") or buf_match.get("src_path")
                    dest_path = buf_match.get("destination_path") or buf_match.get("dest_path") or (fp if norm_type == "RENAMED" else None)

                    payload = {
                        "id": f"db-{rid}",
                        "file_name": fn,
                        "file_path": fp,
                        "file": fn,
                        "path": fp,
                        "event_type": norm_type,
                        "type": norm_type,
                        "source_path": src_path,
                        "src_path": src_path,
                        "destination_path": dest_path,
                        "dest_path": dest_path,
                        "file_size": fs,
                        "risk_score": rs,
                        "risk": "safe" if float(rs or 0) < 50 else "suspicious",
                        "layer": ly,
                        "status": st,
                        "timestamp": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
                        "time": ts.strftime("%H:%M:%S.%f")[:-3] if hasattr(ts, "strftime") else str(ts)[11:23],
                    }
                    result.append(payload)
                return result
        except Exception as err:
            logger.debug("Monitoring DB event query skipped: %s", err)
        with self.lock:
            return list(self.events_buffer)[:limit]

    def get_metrics(self) -> dict:
        with self.lock:
            total = sum(self.event_counts.values())
            elapsed = max(1.0, time.time() - self.start_time) if self.start_time else 1.0
            evidence = self.latest_prediction.get("evidence", {}) if isinstance(self.latest_prediction, dict) else {}
            layer2 = evidence.get("layer2", {}) if isinstance(evidence, dict) else {}
            features = layer2.get("features", {}) if isinstance(layer2, dict) else {}
            file_details = {
                "most_common_extension": features.get("most_common_extension", ""),
                "most_common_extension_count": features.get("most_common_extension_count", 0),
                "unique_extensions": features.get("unique_extensions", 0),
                "total_observed_size": features.get("total_observed_size", 0),
                "average_file_size": features.get("average_file_size", 0.0),
                "maximum_file_size": features.get("maximum_file_size", 0),
                "average_entropy": features.get("average_entropy", 0.0),
                "maximum_entropy": features.get("maximum_entropy", 0.0),
                "unique_files_affected": features.get("unique_files_affected", 0),
                "destructive_activity_ratio": features.get("destructive_activity_ratio", 0.0),
            }
            behavior = {
                "files_created": features.get("files_created", self.event_counts.get("CREATED", 0)),
                "files_modified": features.get("files_modified", self.event_counts.get("MODIFIED", 0)),
                "files_deleted": features.get("files_deleted", self.event_counts.get("DELETED", 0)),
                "files_renamed": features.get("files_renamed", self.event_counts.get("RENAMED", self.event_counts.get("MOVED", 0))),
                "events_per_second": features.get("events_per_second", round(total / elapsed, 2)),
                "creations_per_second": features.get("creations_per_second", 0.0),
                "modifications_per_second": features.get("modifications_per_second", 0.0),
                "deletions_per_second": features.get("deletions_per_second", 0.0),
                "renames_per_second": features.get("renames_per_second", 0.0),
            }
            metrics = [
                {"label": "Files created", "key": "files_created", "value": behavior["files_created"]},
                {"label": "Files modified", "key": "files_modified", "value": behavior["files_modified"]},
                {"label": "Files deleted", "key": "files_deleted", "value": behavior["files_deleted"]},
                {"label": "Files renamed", "key": "files_renamed", "value": behavior["files_renamed"]},
                {"label": "Events / sec", "key": "events_per_second", "value": behavior["events_per_second"]},
                {"label": "Unique files", "key": "unique_files_affected", "value": file_details["unique_files_affected"]},
                {"label": "Destructive ratio", "key": "destructive_activity_ratio", "value": file_details["destructive_activity_ratio"]},
            ]
            return {
                "source": "live",
                "demo": False,
                "window_seconds": WINDOW_SECONDS,
                "metrics": metrics,
                "behavior": behavior,
                "file_details": file_details,
                "features": features,
            }

    def get_locations(self) -> dict:
        with self.lock:
            recent = list(self.settings.get("recent_monitored_directories", []))
            if self.monitored_directory:
                if self.monitored_directory in recent:
                    recent.remove(self.monitored_directory)
                recent.insert(0, self.monitored_directory)
            
            locations_list = []
            for idx, p in enumerate(recent[:5]):
                is_current = (p == self.monitored_directory)
                folder_name = Path(p).name or p
                locations_list.append({
                    "name": folder_name,
                    "path": p,
                    "value": len(self.events_buffer) if is_current else 0,
                    "label": "ACTIVE" if is_current else "PREVIOUS",
                    "state": "active" if is_current else "previous",
                    "is_active": is_current,
                })


            return {
                "source": "live",
                "demo": False,
                "locations": locations_list,
            }


monitor_service = SystemMonitorService()