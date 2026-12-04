"""
Backend prediction adapter for the LOCKED Layer 3 model.

The backend no longer owns a separate mock/real ML implementation.
All production inference is delegated to ml_model.predict.predict().
"""

from __future__ import annotations
from backend.model_metadata import MODEL_METADATA

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from ml_model.predict import predict as layer3_predict

try:
    from backend.database import get_db_connection
except ImportError:
    from database import get_db_connection

logger = logging.getLogger(__name__)

_DEPLOYED = MODEL_METADATA["deployed_model"]
_METRICS = _DEPLOYED["metrics"]


MODEL_NAME = _DEPLOYED["name"]
MODEL_VERSION = _DEPLOYED["version"]

LOCKED_THRESHOLD = _DEPLOYED["threshold"]
FEATURE_COUNT = _DEPLOYED["feature_count"]
MODEL_TEST_SAMPLES = _DEPLOYED["test_samples"]

MODEL_ACCURACY = _METRICS["accuracy"]
MODEL_PRECISION = _METRICS["precision"]
MODEL_RECALL = _METRICS["recall"]
MODEL_F1 = _METRICS["f1"]
MODEL_SPECIFICITY = _METRICS["specificity"]
MODEL_FPR = _METRICS["false_positive_rate"] 


class PredictionService:
    """Thin backend adapter around the locked Layer 3 predictor."""

    def predict(self, features: dict | None = None) -> dict:
        from ml_model.feature_extraction.feature_schema import FEATURE_NAMES, FEATURE_TYPES
        payload = features or {}
        if "features" in payload and isinstance(payload.get("features"), dict):
            payload = payload["features"]
        
        # Map nested or partial dictionaries into canonical 33-feature space
        flat_features = {}
        file_feats = payload.get("file_features", {}) if isinstance(payload.get("file_features"), dict) else {}
        behav_feats = payload.get("behavior_features", {}) if isinstance(payload.get("behavior_features"), dict) else {}
        sys_feats = payload.get("system_features", {}) if isinstance(payload.get("system_features"), dict) else {}

        for fname in FEATURE_NAMES:
            ftype = FEATURE_TYPES[fname]
            val = None
            if fname in payload:
                val = payload[fname]
            elif fname in behav_feats:
                val = behav_feats[fname]
            elif fname in file_feats:
                val = file_feats[fname]
            elif fname in sys_feats:
                val = sys_feats[fname]

            if val is not None:
                if isinstance(val, (list, tuple, set)):
                    val = len(val)
                if ftype == "categorical":
                    flat_features[fname] = str(val)
                elif ftype == "int":
                    flat_features[fname] = int(val)
                else:
                    flat_features[fname] = float(val)
            else:
                if ftype == "categorical":
                    flat_features[fname] = ".txt"
                elif ftype == "int":
                    flat_features[fname] = 0
                else:
                    flat_features[fname] = 0.0

        result = dict(layer3_predict(flat_features))
        result.setdefault("model", MODEL_NAME)
        result.setdefault("version", MODEL_VERSION)
        result.setdefault("threshold", LOCKED_THRESHOLD)
        result.setdefault("feature_count", FEATURE_COUNT)
        result["model_accuracy"] = MODEL_ACCURACY
        result["model_test_samples"] = MODEL_TEST_SAMPLES
        return result

    def get_latest_prediction(self) -> dict:
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT p.id, p.prediction, p.confidence, p.risk_score,
                       p.model_name, p.model_version, p.evidence_json,
                       p.timestamp,
                       m.file_name, m.file_path, m.event_type
                FROM predictions p
                LEFT JOIN monitoring_logs m ON p.monitoring_log_id = m.id
                WHERE p.model_name != 'DEMO'
                ORDER BY p.id DESC LIMIT 1
                """
            )
            row = cursor.fetchone()
            cursor.close()
            conn.close()
            if not row:
                return {
                    "source": "live",
                    "demo": False,
                    "status": "no_prediction",
                    "model": MODEL_NAME,
                    "version": MODEL_VERSION,
                    "threshold": LOCKED_THRESHOLD,
                    "feature_count": FEATURE_COUNT,
                    "model_accuracy": MODEL_ACCURACY,
                    "model_test_samples": MODEL_TEST_SAMPLES,
                }

            if isinstance(row, dict):
                pid = row["id"]
                prediction = row["prediction"]
                confidence = float(row["confidence"])
                risk_score = float(row["risk_score"] or 0.0)
                model_name = row["model_name"]
                model_version = row["model_version"]
                evidence = row.get("evidence_json")
                timestamp = row["timestamp"]
                file_name = row.get("file_name")
                file_path = row.get("file_path")
                event_type = row.get("event_type")
            else:
                (
                    pid, prediction, confidence, risk_score,
                    model_name, model_version, evidence, timestamp,
                    file_name, file_path, event_type,
                ) = row

            if isinstance(evidence, str):
                try:
                    evidence = json.loads(evidence)
                except json.JSONDecodeError:
                    evidence = {}
            evidence = evidence or {}

            prediction_section = evidence.get("prediction", {})
            risk_section = evidence.get("risk_decision", {})
            alert_section = evidence.get("alert", {})
            layer2 = evidence.get("layer2", {})
            # Layer 4 is the authoritative source for the precise risk score.
            # The DB risk_score column may contain a rounded legacy integer.
            try:
                precise_risk_score = float(
                    risk_section.get("risk_score", risk_score)
                )
            except (TypeError, ValueError):
                precise_risk_score = float(risk_score or 0.0)

            risk_score = precise_risk_score

            ransomware_probability = prediction_section.get(
                "ransomware_probability",
                prediction_section.get("probability"),
            )
            raw_risk_score = risk_section.get("risk_score")
            if raw_risk_score is None:
                raw_risk_score = evidence.get("risk_score", risk_score)
            try:
                precise_risk_score = round(float(raw_risk_score), 2)
            except (ValueError, TypeError):
                precise_risk_score = risk_score

            risk_level = risk_section.get("risk_level") or (
                "CRITICAL" if precise_risk_score >= 75 else
                "HIGH" if precise_risk_score >= 50 else
                "GUARDED" if precise_risk_score >= 25 else
                "LOW"
            )

            ts = timestamp.isoformat() if hasattr(timestamp, "isoformat") else str(timestamp)

            return {
                "source": "live",
                "demo": False,
                "id": pid,
                "prediction": prediction,
                "classification": prediction,
                "confidence": confidence,
                "ransomware_probability": ransomware_probability,
                "benign_probability": prediction_section.get("benign_probability"),
                "risk_score": precise_risk_score,
                "risk_level": risk_level,
                "decision": risk_section.get("decision"),
                "model": model_name,
                "model_name": model_name,
                "model_version": model_version,
                "version": model_version,
                "threshold": prediction_section.get("threshold", LOCKED_THRESHOLD),
                "feature_count": layer2.get("feature_count", FEATURE_COUNT),
                "inference_ms": prediction_section.get("inference_ms"),
                "model_accuracy": MODEL_ACCURACY,
                "model_precision": MODEL_PRECISION,
                "model_recall": MODEL_RECALL,
                "model_f1": MODEL_F1,
                "model_specificity": MODEL_SPECIFICITY,
                "model_fpr": MODEL_FPR,
                "model_test_samples": MODEL_TEST_SAMPLES,
                "evidence": evidence,
                "alert": alert_section,
                "triage": evidence.get("triage"),
                "rulebook": evidence.get("rulebook"),
                "ransomware_type": (evidence.get("triage") or {}).get("ransomware_type"),
                "triage_confidence": (evidence.get("triage") or {}).get("confidence"),
                "matched_indicators": (evidence.get("triage") or {}).get("matched_indicators", []),
                "file_name": file_name,
                "file_path": file_path,
                "event_type": event_type,
                "created_at": ts,
            }
        except Exception as err:
            logger.warning("Unable to load latest prediction from DB: %s", err)
            try:
                from backend.monitor import monitor_service
                status = monitor_service.get_status()
                pred_sec = monitor_service.latest_prediction or {}
                risk_sec = monitor_service.latest_risk_decision or {}
                alert_sec = monitor_service.latest_alert or {}
                triage_sec = getattr(monitor_service, "latest_triage", None)
                rulebook_sec = getattr(monitor_service, "latest_rulebook", None)
                return {
                    "source": "live",
                    "demo": False,
                    "status": "database_unavailable",
                    "prediction": monitor_service.latest_classification or "SAFE",
                    "classification": monitor_service.latest_classification or "SAFE",
                    "confidence": pred_sec.get("confidence", 99.0),
                    "ransomware_probability": pred_sec.get("ransomware_probability", 0.01),
                    "benign_probability": pred_sec.get("benign_probability", 0.99),
                    "risk_score": round(monitor_service.latest_risk_score, 2),
                    "risk_level": monitor_service.latest_risk_level or "LOW",
                    "decision": risk_sec.get("decision", "NO_RANSOMWARE_DECISION"),
                    "model": MODEL_NAME,
                    "model_name": MODEL_NAME,
                    "model_version": MODEL_VERSION,
                    "version": MODEL_VERSION,
                    "threshold": LOCKED_THRESHOLD,
                    "feature_count": FEATURE_COUNT,
                    "model_accuracy": MODEL_ACCURACY,
                    "model_test_samples": MODEL_TEST_SAMPLES,
                    "alert": alert_sec,
                    "triage": triage_sec,
                    "rulebook": rulebook_sec,
                    "ransomware_type": triage_sec.get("ransomware_type") if triage_sec else None,
                    "triage_confidence": triage_sec.get("confidence") if triage_sec else None,
                    "matched_indicators": triage_sec.get("matched_indicators", []) if triage_sec else [],
                }
            except Exception:
                return {
                    "source": "live",
                    "demo": False,
                    "status": "database_unavailable",
                    "model": MODEL_NAME,
                    "version": MODEL_VERSION,
                    "threshold": LOCKED_THRESHOLD,
                    "feature_count": FEATURE_COUNT,
                    "model_accuracy": MODEL_ACCURACY,
                    "model_test_samples": MODEL_TEST_SAMPLES,
                }


    def get_model_info(self) -> dict:
        return {
            "model": MODEL_NAME,
            "version": MODEL_VERSION,
            "status": "LOCKED",
            "threshold": LOCKED_THRESHOLD,
            "feature_count": FEATURE_COUNT,
            "positive_class": "RANSOMWARE_LIKE",
            "negative_class": "BENIGN",
            "test_samples": MODEL_TEST_SAMPLES,
            "accuracy": MODEL_ACCURACY,
            "precision": MODEL_PRECISION,
            "recall": MODEL_RECALL,
            "f1": MODEL_F1,
            "specificity": MODEL_SPECIFICITY,
            "false_positive_rate": MODEL_FPR,
            "roc_auc": 1.0,
            "note": "Metrics are the locked final held-out benchmark; live probability/confidence are separate.",
        }


prediction_service = PredictionService()
