"""Isolated unit tests for backend/yara_engine (Phase 4-10)."""

from __future__ import annotations

from pathlib import Path

import yara

from backend.yara_engine import ScanLimits, YaraRuleManager, YaraScanner


def test_yara_import_and_rule_compilation(tmp_path):
    assert yara.__version__
    good_rule = tmp_path / "test_good.yar"
    good_rule.write_text(
        'rule Test_Sim_Marker { meta: severity = "high" strings: $a = "ARGUS_SIM_MARKER" condition: $a }',
        encoding="utf-8",
    )
    bad_rule = tmp_path / "test_bad.yar"
    bad_rule.write_text("rule Broken { condition: undefined_symbol_xyz }", encoding="utf-8")

    mgr = YaraRuleManager()
    res = mgr.load_rule_files([good_rule, bad_rule])
    assert res["compiled_count"] == 1
    assert res["rejected_count"] == 1
    assert res["rule_sha256"]


def test_yara_scan_match_benign_cache_and_invalidation(tmp_path):
    r1 = tmp_path / "r1.yar"
    r1.write_text(
        'rule Sim_Ransom_Note { meta: severity = "critical" strings: $s = "SIMULATED_DECRYPT_KEY" condition: $s }',
        encoding="utf-8",
    )
    mgr = YaraRuleManager()
    mgr.load_rule_files([r1])
    scanner = YaraScanner(rule_manager=mgr)

    mal_file = tmp_path / "note.txt"
    mal_file.write_text("Pay BTC: SIMULATED_DECRYPT_KEY", encoding="utf-8")
    benign_file = tmp_path / "clean.txt"
    benign_file.write_text("Normal user document", encoding="utf-8")

    res_match = scanner.scan_file(mal_file, incident_id="INC-YARA-1", artifact_id="ART-1")
    assert res_match["scan_status"] == "MATCHED"
    assert res_match["matches_count"] == 1
    m = res_match["matches"][0]
    assert m["rule_name"] == "Sim_Ransom_Note"
    assert m["incident_id"] == "INC-YARA-1"
    assert m["matched_strings"][0]["identifier"] == "$s"
    assert "SIMULATED_DECRYPT_KEY" not in str(m["matched_strings"])  # no raw content leaked

    # Second scan hits cache
    res_cached = scanner.scan_file(mal_file)
    assert res_cached["cache_hits"] == 1
    assert res_cached["matches_count"] == 1

    # Benign file is CLEAN
    res_clean = scanner.scan_file(benign_file)
    assert res_clean["scan_status"] == "CLEAN"
    assert res_clean["matches_count"] == 0

    # Rule-set change invalidates cache
    r2 = tmp_path / "r2.yar"
    r2.write_text('rule Other_Rule { strings: $b = "OTHER" condition: $b }', encoding="utf-8")
    mgr.load_rule_files([r2])
    res_after_rehash = scanner.scan_file(mal_file)
    assert res_after_rehash["cache_hits"] == 0
    assert res_after_rehash["scan_status"] == "CLEAN"


def test_yara_size_limit_and_excluded_directory(tmp_path):
    r1 = tmp_path / "r1.yar"
    r1.write_text('rule Any_A { strings: $a = "A" condition: $a }', encoding="utf-8")
    mgr = YaraRuleManager()
    mgr.load_rule_files([r1])

    scanner = YaraScanner(rule_manager=mgr, limits=ScanLimits(max_file_size_bytes=10))
    big = tmp_path / "big.bin"
    big.write_bytes(b"A" * 100)
    res_big = scanner.scan_file(big)
    assert res_big["scan_status"] == "SKIPPED_SIZE_LIMIT"
    assert res_big["files_skipped"] == 1

    res_excl = scanner.scan_directory(Path("tools/vendor"))
    assert res_excl["scan_status"] == "REJECTED_EXCLUDED_PATH"
