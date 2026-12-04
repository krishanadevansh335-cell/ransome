"""
Layer 4 - Risk / Decision Engine
================================

Combines:

    Layer 3
        ML ransomware probability

    Layer 2
        Filesystem behavioral evidence

    Layer 6A
        Process / VSS / system evidence

    Layer 6B
        Honeypot / decoy evidence

and produces a final explainable security risk decision.

IMPORTANT
---------
Layer 4 does NOT retrain the ML model.

Layer 4 does NOT change the locked Layer 3 threshold.

Layer 4 converts multiple security signals into one
final risk score and risk level.

Initial risk levels:

    0-24    LOW
    25-49   GUARDED
    50-74   HIGH
    75-100  CRITICAL

Initial evidence weights:

    Layer 3 ML          50%
    Layer 2 filesystem  20%
    Layer 6A system     15%
    Layer 6B honeypot   15%
"""

from __future__ import annotations

from typing import Any, Dict, List


# ================================================================
# CONFIGURATION
# ================================================================

ML_WEIGHT = 0.50
FILESYSTEM_WEIGHT = 0.20
SYSTEM_WEIGHT = 0.15
HONEYPOT_WEIGHT = 0.15

LOW_MAX = 24
GUARDED_MAX = 49
HIGH_MAX = 74


# ================================================================
# VALIDATION
# ================================================================

def _validate_weights() -> None:

    total = (
        ML_WEIGHT
        + FILESYSTEM_WEIGHT
        + SYSTEM_WEIGHT
        + HONEYPOT_WEIGHT
    )

    if abs(total - 1.0) > 1e-9:

        raise ValueError(
            f"Layer 4 evidence weights must sum to 1.0. "
            f"Current total: {total}"
        )


_validate_weights()


# ================================================================
# HELPERS
# ================================================================

def _clamp(
    value: float,
    minimum: float = 0.0,
    maximum: float = 100.0,
) -> float:

    return max(
        minimum,
        min(
            maximum,
            float(value),
        ),
    )


def _as_bool(
    value: Any,
) -> bool:

    if isinstance(
        value,
        bool,
    ):
        return value

    if isinstance(
        value,
        str,
    ):

        return value.strip().lower() in {
            "true",
            "1",
            "yes",
            "detected",
            "suspicious",
        }

    return bool(value)


def _safe_float(
    value: Any,
    default: float = 0.0,
) -> float:

    try:

        return float(value)

    except (
        TypeError,
        ValueError,
    ):

        return default


def _get(
    data: Dict[str, Any],
    *keys: str,
    default: Any = None,
) -> Any:

    """
    Return the first available key.
    """

    for key in keys:

        if key in data:

            return data[key]

    return default


# ================================================================
# LAYER 3 EVIDENCE
# ================================================================

def calculate_ml_evidence(
    prediction: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Convert Layer 3 ransomware probability into a
    0-100 evidence score.
    """

    probability = _safe_float(
        prediction.get(
            "ransomware_probability",
            prediction.get(
                "probability",
                0.0,
            ),
        )
    )

    probability = max(
        0.0,
        min(
            1.0,
            probability,
        ),
    )

    score = probability * 100.0

    return {
        "score": round(
            score,
            2,
        ),
        "probability": round(
            probability,
            6,
        ),
        "classification": prediction.get(
            "classification",
            "UNKNOWN",
        ),
    }


# ================================================================
# LAYER 2 FILESYSTEM EVIDENCE
# ================================================================

def calculate_filesystem_evidence(
    layer2: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Convert Layer-2 file behavior into a 0-100 evidence score.

    The score emphasizes:
        modification rate
        deletion activity
        rename activity
        destructive activity
        entropy
        affected-file count
    """

    features = (
        layer2.get(
            "features",
            layer2,
        )
    )

    files_created = _safe_float(
        features.get(
            "files_created",
            0,
        )
    )

    files_modified = _safe_float(
        features.get(
            "files_modified",
            0,
        )
    )

    files_deleted = _safe_float(
        features.get(
            "files_deleted",
            0,
        )
    )

    files_renamed = _safe_float(
        features.get(
            "files_renamed",
            0,
        )
    )

    modifications_per_second = _safe_float(
        features.get(
            "modifications_per_second",
            0,
        )
    )

    deletions_per_second = _safe_float(
        features.get(
            "deletions_per_second",
            0,
        )
    )

    renames_per_second = _safe_float(
        features.get(
            "renames_per_second",
            0,
        )
    )

    destructive_ratio = _safe_float(
        features.get(
            "destructive_activity_ratio",
            0,
        )
    )

    average_entropy = _safe_float(
        features.get(
            "average_entropy",
            0,
        )
    )

    maximum_entropy = _safe_float(
        features.get(
            "maximum_entropy",
            0,
        )
    )

    unique_files = _safe_float(
        features.get(
            "unique_files_affected",
            0,
        )
    )

    # -------------------------------------------------------------
    # Individual evidence components
    # -------------------------------------------------------------

    modification_signal = _clamp(
        modifications_per_second * 8.0
    )

    deletion_signal = _clamp(
        deletions_per_second * 15.0
    )

    rename_signal = _clamp(
        renames_per_second * 10.0
    )

    destructive_signal = _clamp(
        destructive_ratio * 250.0
    )

    entropy_signal = _clamp(
        max(
            0.0,
            average_entropy - 5.0,
        )
        * 20.0
    )

    maximum_entropy_signal = _clamp(
        max(
            0.0,
            maximum_entropy - 6.5,
        )
        * 66.6667
    )

    affected_file_signal = _clamp(
        unique_files / 5.0
    )

    score = (
        modification_signal * 0.22
        + deletion_signal * 0.15
        + rename_signal * 0.15
        + destructive_signal * 0.20
        + entropy_signal * 0.10
        + maximum_entropy_signal * 0.08
        + affected_file_signal * 0.10
    )

    return {
        "score": round(
            _clamp(score),
            2,
        ),
        "signals": {
            "files_created":
                int(files_created),

            "files_modified":
                int(files_modified),

            "files_deleted":
                int(files_deleted),

            "files_renamed":
                int(files_renamed),

            "modifications_per_second":
                modifications_per_second,

            "deletions_per_second":
                deletions_per_second,

            "renames_per_second":
                renames_per_second,

            "destructive_activity_ratio":
                destructive_ratio,

            "average_entropy":
                average_entropy,

            "maximum_entropy":
                maximum_entropy,

            "unique_files_affected":
                int(unique_files),
        },
    }


# ================================================================
# LAYER 6A SYSTEM EVIDENCE
# ================================================================

def calculate_system_evidence(
    layer6a: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Calculate evidence from Layer 6A.

    Supports:
        process activity
        VSSAdmin detection
        shadow-copy activity
    """

    vssadmin_detected = _as_bool(
        _get(
            layer6a,
            "vssadmin_detected",
            default=False,
        )
    )

    vss_activity_detected = _as_bool(
        _get(
            layer6a,
            "vss_activity_detected",
            default=False,
        )
    )

    system_activity_detected = _as_bool(
        _get(
            layer6a,
            "system_activity_detected",
            default=False,
        )
    )

    suspicious_process_activity = _as_bool(
        _get(
            layer6a,
            "suspicious_process_activity",
            default=False,
        )
    )

    score = 0.0

    reasons: List[str] = []

    if vssadmin_detected:

        score += 45.0

        reasons.append(
            "VSSAdmin activity detected"
        )

    if vss_activity_detected:

        score += 35.0

        reasons.append(
            "Shadow-copy/VSS activity detected"
        )

    if suspicious_process_activity:

        score += 15.0

        reasons.append(
            "Suspicious process activity detected"
        )

    if system_activity_detected:

        score += 10.0

        reasons.append(
            "System activity detected"
        )

    return {
        "score": round(
            _clamp(score),
            2,
        ),
        "reasons": reasons,
        "signals": {
            "vssadmin_detected":
                vssadmin_detected,

            "vss_activity_detected":
                vss_activity_detected,

            "suspicious_process_activity":
                suspicious_process_activity,

            "system_activity_detected":
                system_activity_detected,
        },
    }


# ================================================================
# LAYER 6B HONEYPOT EVIDENCE
# ================================================================

def calculate_honeypot_evidence(
    layer6b: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Calculate honeypot/decoy evidence.
    """

    suspicious_activity = _as_bool(
        _get(
            layer6b,
            "suspicious_activity",
            "honeypot_suspicious",
            default=False,
        )
    )

    honeypot_activity = _as_bool(
        _get(
            layer6b,
            "honeypot_activity_detected",
            default=False,
        )
    )

    events_observed = _safe_float(
        _get(
            layer6b,
            "events_observed",
            default=0,
        )
    )

    files_modified = _safe_float(
        _get(
            layer6b,
            "files_modified",
            default=0,
        )
    )

    files_renamed = _safe_float(
        _get(
            layer6b,
            "files_renamed",
            default=0,
        )
    )

    files_deleted = _safe_float(
        _get(
            layer6b,
            "files_deleted",
            default=0,
        )
    )

    score = 0.0

    reasons: List[str] = []

    if suspicious_activity:

        score += 70.0

        reasons.append(
            "Suspicious honeypot activity detected"
        )

    if honeypot_activity:

        score += 20.0

        reasons.append(
            "Honeypot activity detected"
        )

    if events_observed > 0:

        score += min(
            10.0,
            events_observed,
        )

    if files_modified > 0:

        reasons.append(
            "Honeypot files modified"
        )

    if files_renamed > 0:

        reasons.append(
            "Honeypot files renamed"
        )

    if files_deleted > 0:

        reasons.append(
            "Honeypot files deleted"
        )

    return {
        "score": round(
            _clamp(score),
            2,
        ),
        "reasons": reasons,
        "signals": {
            "suspicious_activity":
                suspicious_activity,

            "honeypot_activity_detected":
                honeypot_activity,

            "events_observed":
                int(events_observed),

            "files_modified":
                int(files_modified),

            "files_renamed":
                int(files_renamed),

            "files_deleted":
                int(files_deleted),
        },
    }


# ================================================================
# FINAL RISK LEVEL
# ================================================================

def risk_level_from_score(
    score: float,
) -> str:

    score = _clamp(
        score
    )

    if score <= LOW_MAX:

        return "LOW"

    if score <= GUARDED_MAX:

        return "GUARDED"

    if score <= HIGH_MAX:

        return "HIGH"

    return "CRITICAL"


# ================================================================
# FINAL DECISION
# ================================================================

def evaluate_risk(
    layer2: Dict[str, Any],
    prediction: Dict[str, Any],
    layer6a: Dict[str, Any],
    layer6b: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Generate the final Layer-4 risk decision.

    Layer 4 does not modify Layer 3.

    It combines independent evidence sources.
    """

    ml = calculate_ml_evidence(
        prediction
    )

    filesystem = calculate_filesystem_evidence(
        layer2
    )

    system = calculate_system_evidence(
        layer6a
    )

    honeypot = calculate_honeypot_evidence(
        layer6b
    )

    weighted_score = (
        ml["score"] * ML_WEIGHT
        + filesystem["score"] * FILESYSTEM_WEIGHT
        + system["score"] * SYSTEM_WEIGHT
        + honeypot["score"] * HONEYPOT_WEIGHT
    )

    weighted_score = _clamp(
        weighted_score
    )

    reasons: List[str] = []

    if ml["probability"] >= 0.69:

        reasons.append(
            "Layer 3 ML probability crossed the "
            "locked ransomware threshold"
        )

    if filesystem["score"] >= 50:

        reasons.append(
            "Filesystem behavior shows elevated "
            "ransomware-like activity"
        )

    if system["score"] >= 40:

        reasons.append(
            "System-level security indicators detected"
        )

    if honeypot["score"] >= 50:

        reasons.append(
            "Honeypot evidence strongly indicates "
            "suspicious activity"
        )

    reasons.extend(
        system["reasons"]
    )

    reasons.extend(
        honeypot["reasons"]
    )

    # -------------------------------------------------------------
    # Honeypot escalation rule
    # -------------------------------------------------------------
    #
    # Honeypot evidence is deliberately treated as strong evidence.
    #
    # This means a suspicious decoy interaction can elevate the
    # final decision even if ML probability is slightly below 0.69.
    # -------------------------------------------------------------

    level = risk_level_from_score(
        weighted_score
    )

    if honeypot["signals"][
        "suspicious_activity"
    ]:

        if level in {
            "LOW",
            "GUARDED",
        }:

            level = "HIGH"

            reasons.append(
                "Risk escalated because suspicious "
                "honeypot activity overrides a low "
                "aggregate score"
            )

    # -------------------------------------------------------------
    # Strong multi-signal escalation
    # -------------------------------------------------------------

    ransomware_signals = 0

    if ml["probability"] >= 0.69:
        ransomware_signals += 1

    if filesystem["score"] >= 60:
        ransomware_signals += 1

    if system["score"] >= 40:
        ransomware_signals += 1

    if honeypot["score"] >= 50:
        ransomware_signals += 1

    if ransomware_signals >= 3:

        if level != "CRITICAL":

            level = "CRITICAL"

        reasons.append(
            "Three or more independent ransomware "
            "evidence sources are active"
        )

    return {
        "performed": True,

        "risk_score": round(
            weighted_score,
            2,
        ),

        "risk_level":
            level,

        "decision": (
            "RANSOMWARE_RISK"
            if level in {
                "HIGH",
                "CRITICAL",
            }
            else "NO_RANSOMWARE_DECISION"
        ),

        "evidence": {
            "layer3_ml":
                ml,

            "layer2_filesystem":
                filesystem,

            "layer6a_system":
                system,

            "layer6b_honeypot":
                honeypot,
        },

        "weights": {
            "layer3_ml":
                ML_WEIGHT,

            "layer2_filesystem":
                FILESYSTEM_WEIGHT,

            "layer6a_system":
                SYSTEM_WEIGHT,

            "layer6b_honeypot":
                HONEYPOT_WEIGHT,
        },

        "ransomware_signal_count":
            ransomware_signals,

        "reasons":
            reasons,
    }


# ================================================================
# STANDALONE TEST
# ================================================================

def main() -> None:

    print("=" * 80)
    print(
        "LAYER 4 — RISK ENGINE TEST"
    )
    print("=" * 80)

    # -------------------------------------------------------------
    # Scenario 1: benign
    # -------------------------------------------------------------

    benign_layer2 = {
        "features": {
            "files_created": 3,
            "files_modified": 4,
            "files_deleted": 0,
            "files_renamed": 0,
            "modifications_per_second": 0.2,
            "deletions_per_second": 0.0,
            "renames_per_second": 0.0,
            "destructive_activity_ratio": 0.0,
            "average_entropy": 4.0,
            "maximum_entropy": 4.2,
            "unique_files_affected": 3,
        }
    }

    benign_prediction = {
        "classification": "SAFE",
        "probability": 0.15,
        "ransomware_probability": 0.15,
    }

    benign_layer6a = {
        "vssadmin_detected": False,
        "vss_activity_detected": False,
        "suspicious_process_activity": False,
        "system_activity_detected": False,
    }

    benign_layer6b = {
        "suspicious_activity": False,
        "honeypot_activity_detected": False,
        "events_observed": 0,
    }

    benign_result = evaluate_risk(
        layer2=benign_layer2,
        prediction=benign_prediction,
        layer6a=benign_layer6a,
        layer6b=benign_layer6b,
    )

    print()
    print(
        "SCENARIO 1 — BENIGN"
    )

    print(
        f"Risk score : "
        f"{benign_result['risk_score']}"
    )

    print(
        f"Risk level : "
        f"{benign_result['risk_level']}"
    )

    # -------------------------------------------------------------
    # Scenario 2: ransomware-like
    # -------------------------------------------------------------

    ransomware_layer2 = {
        "features": {
            "files_created": 100,
            "files_modified": 250,
            "files_deleted": 80,
            "files_renamed": 100,
            "modifications_per_second": 8.5,
            "deletions_per_second": 3.2,
            "renames_per_second": 3.3,
            "destructive_activity_ratio": 0.30,
            "average_entropy": 7.8,
            "maximum_entropy": 7.99,
            "unique_files_affected": 200,
        }
    }

    ransomware_prediction = {
        "classification": "RANSOMWARE",
        "probability": 0.94,
        "ransomware_probability": 0.94,
    }

    ransomware_layer6a = {
        "vssadmin_detected": True,
        "vss_activity_detected": True,
        "suspicious_process_activity": True,
        "system_activity_detected": True,
    }

    ransomware_layer6b = {
        "suspicious_activity": True,
        "honeypot_activity_detected": True,
        "events_observed": 5,
        "files_modified": 4,
        "files_renamed": 2,
        "files_deleted": 1,
    }

    ransomware_result = evaluate_risk(
        layer2=ransomware_layer2,
        prediction=ransomware_prediction,
        layer6a=ransomware_layer6a,
        layer6b=ransomware_layer6b,
    )

    print()
    print(
        "SCENARIO 2 — RANSOMWARE-LIKE"
    )

    print(
        f"Risk score : "
        f"{ransomware_result['risk_score']}"
    )

    print(
        f"Risk level : "
        f"{ransomware_result['risk_level']}"
    )

    print(
        f"Decision   : "
        f"{ransomware_result['decision']}"
    )

    # -------------------------------------------------------------
    # Scenario 3: honeypot escalation
    # -------------------------------------------------------------

    honeypot_result = evaluate_risk(
        layer2=benign_layer2,
        prediction={
            "classification": "SAFE",
            "probability": 0.55,
            "ransomware_probability": 0.55,
        },
        layer6a=benign_layer6a,
        layer6b={
            "suspicious_activity": True,
            "honeypot_activity_detected": True,
            "events_observed": 1,
            "files_modified": 1,
        },
    )

    print()
    print(
        "SCENARIO 3 — HONEYPOT ESCALATION"
    )

    print(
        f"Risk score : "
        f"{honeypot_result['risk_score']}"
    )

    print(
        f"Risk level : "
        f"{honeypot_result['risk_level']}"
    )

    # -------------------------------------------------------------
    # Assertions
    # -------------------------------------------------------------

    if benign_result[
        "risk_level"
    ] not in {
        "LOW",
        "GUARDED",
    }:

        raise RuntimeError(
            "Benign scenario unexpectedly produced "
            "high risk."
        )

    if ransomware_result[
        "risk_level"
    ] not in {
        "HIGH",
        "CRITICAL",
    }:

        raise RuntimeError(
            "Ransomware-like scenario did not "
            "produce elevated risk."
        )

    if honeypot_result[
        "risk_level"
    ] not in {
        "HIGH",
        "CRITICAL",
    }:

        raise RuntimeError(
            "Suspicious honeypot activity did not "
            "escalate risk."
        )

    print()
    print("=" * 80)
    print(
        "LAYER 4 RISK ENGINE TEST PASSED"
    )
    print("=" * 80)


if __name__ == "__main__":
    main()