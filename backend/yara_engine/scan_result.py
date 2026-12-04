"""Consistent YARA scan result and match schemas."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class YaraMatchRecord:
    scan_id: str
    incident_id: Optional[str]
    artifact_id: Optional[str]
    file_path: str
    file_name: str
    file_size: int
    file_sha256: str
    scan_timestamp: str
    yara_version: str
    rule_name: str
    rule_namespace: str
    rule_source: str
    rule_source_version: str
    rule_sha256: str
    matched_strings: List[Dict[str, Any]] = field(default_factory=list)
    external_variables: Dict[str, Any] = field(default_factory=dict)
    severity: str = "medium"
    classification: str = "malware_signature_match"
    scan_status: str = "MATCHED"
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class YaraScanSummary:
    scan_id: str
    incident_id: Optional[str]
    target: str
    scan_timestamp: str
    yara_version: str
    rule_source: str
    rule_source_version: str
    rule_sha256: str
    files_scanned: int = 0
    files_skipped: int = 0
    cache_hits: int = 0
    matches_count: int = 0
    scan_status: str = "COMPLETED"
    matches: List[Dict[str, Any]] = field(default_factory=list)
    skipped_files: List[Dict[str, str]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
