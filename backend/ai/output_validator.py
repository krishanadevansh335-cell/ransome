"""Strict JSON parser and schema validator for local LLM outputs."""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, Optional, Set

from .provider_interface import MalformedOutputError, SchemaValidationError
from .schemas import VALID_CLASSIFICATIONS, VALID_SEVERITIES


def validate_llm_output(
    raw: Any,
    allowed_evidence_refs: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """
    Validate raw string or dict from a local LLM against the investigation schema.
    Rejects malformed JSON, missing required fields, out-of-enum labels, and
    fabricated evidence_refs when `allowed_evidence_refs` is provided.
    """
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except Exception as err:
            raise MalformedOutputError(f"Invalid JSON from local LLM: {err}") from err
    elif isinstance(raw, dict):
        parsed = raw
    else:
        raise MalformedOutputError(f"Expected JSON string or dict, got {type(raw).__name__}")

    if not isinstance(parsed, dict):
        raise SchemaValidationError("LLM output root must be a JSON object")

    required = ("investigation_id", "classification", "severity", "confidence")
    for key in required:
        if key not in parsed:
            raise SchemaValidationError(f"Missing required field: {key}")

    classification = str(parsed["classification"]).strip().lower()
    if classification not in VALID_CLASSIFICATIONS:
        raise SchemaValidationError(f"Invalid classification: {classification!r}")

    severity = str(parsed["severity"]).strip().lower()
    if severity not in VALID_SEVERITIES:
        raise SchemaValidationError(f"Invalid severity: {severity!r}")

    try:
        confidence = float(parsed["confidence"])
    except (TypeError, ValueError) as err:
        raise SchemaValidationError("confidence must be numeric") from err
    if not (0.0 <= confidence <= 1.0):
        raise SchemaValidationError(f"confidence out of [0.0, 1.0]: {confidence}")

    findings = parsed.get("findings") or []
    if not isinstance(findings, list):
        raise SchemaValidationError("findings must be a list")

    allowed_set: Optional[Set[str]] = set(allowed_evidence_refs) if allowed_evidence_refs is not None else None
    for item in findings:
        if not isinstance(item, dict) or not item.get("finding"):
            raise SchemaValidationError("Each finding must be an object with 'finding'")
        refs = item.get("evidence_refs") or []
        if not isinstance(refs, list):
            raise SchemaValidationError("finding.evidence_refs must be a list")
        if allowed_set is not None:
            unknown = [r for r in refs if r not in allowed_set]
            if unknown:
                raise SchemaValidationError(f"Fabricated evidence_refs: {unknown}")

    return {
        "investigation_id": str(parsed["investigation_id"]),
        "classification": classification,
        "severity": severity,
        "confidence": round(confidence, 4),
        "findings": findings,
        "hypotheses": parsed.get("hypotheses") or [],
        "missing_evidence": parsed.get("missing_evidence") or [],
        "mitre_techniques": parsed.get("mitre_techniques") or [],
        "recommended_actions": parsed.get("recommended_actions") or [],
        "requires_human_review": bool(parsed.get("requires_human_review", True)),
    }
