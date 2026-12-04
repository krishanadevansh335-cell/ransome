"""Local YARA rule manager, validator, and compiler with SHA-256 manifest."""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yara

logger = logging.getLogger(__name__)

DEFAULT_EXTERNALS: Dict[str, Any] = {
    "filename": "",
    "filepath": "",
    "extension": "",
    "filetype": "",
    "owner": "",
}


class YaraRuleManager:
    """Loads, validates, hashes, and compiles approved local YARA rules."""

    def __init__(self, source_name: str = "argus_local", source_version: str = "1.0.0") -> None:
        self.source_name = source_name
        self.source_version = source_version
        self.compiled_rules: Optional[yara.Rules] = None
        self.loaded_files: Dict[str, str] = {}  # path -> sha256
        self.rejected_files: List[Dict[str, str]] = []
        self.combined_rule_sha256: str = ""

    def load_rule_files(self, rule_paths: List[Path], externals: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Validate each rule file individually, then compile all valid rules together."""
        ext_vars = dict(DEFAULT_EXTERNALS)
        if externals:
            ext_vars.update(externals)

        valid_sources: Dict[str, str] = {}
        loaded: Dict[str, str] = {}
        rejected: List[Dict[str, str]] = []
        seen_hashes: set[str] = set()

        for raw_path in rule_paths:
            p = Path(raw_path).resolve()
            if not p.exists() or not p.is_file():
                rejected.append({"path": str(p), "reason": "Rule file does not exist"})
                continue
            if p.suffix.lower() not in (".yar", ".yara"):
                rejected.append({"path": str(p), "reason": "Unsupported rule extension"})
                continue

            try:
                content = p.read_text(encoding="utf-8", errors="replace")
            except Exception as err:
                rejected.append({"path": str(p), "reason": f"Unreadable: {err}"})
                continue

            file_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if file_hash in seen_hashes:
                continue  # prevent duplicate rule loading
            seen_hashes.add(file_hash)

            try:
                yara.compile(source=content, externals=ext_vars, includes=True)
            except yara.SyntaxError as err:
                rejected.append({"path": str(p), "reason": f"SyntaxError: {err}"})
                continue
            except yara.Error as err:
                rejected.append({"path": str(p), "reason": f"YaraError: {err}"})
                continue

            ns = f"ns_{len(valid_sources)}_{p.stem}"
            valid_sources[ns] = content
            loaded[str(p)] = file_hash

        if valid_sources:
            self.compiled_rules = yara.compile(sources=valid_sources, externals=ext_vars, includes=True)
            combined = "|".join(sorted(loaded.values()))
            self.combined_rule_sha256 = hashlib.sha256(combined.encode("utf-8")).hexdigest()
        else:
            self.compiled_rules = None
            self.combined_rule_sha256 = ""

        self.loaded_files = loaded
        self.rejected_files = rejected
        return {
            "compiled_count": len(loaded),
            "rejected_count": len(rejected),
            "rule_sha256": self.combined_rule_sha256,
            "rejected_files": rejected,
        }

    def get_status(self) -> Dict[str, Any]:
        return {
            "yara_version": yara.__version__,
            "source": self.source_name,
            "source_version": self.source_version,
            "compiled_files": len(self.loaded_files),
            "rejected_files": len(self.rejected_files),
            "rule_sha256": self.combined_rule_sha256,
            "ready": self.compiled_rules is not None,
        }


default_rule_manager = YaraRuleManager()
