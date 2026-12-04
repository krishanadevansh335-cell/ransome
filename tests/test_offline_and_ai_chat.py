"""Offline operational pipeline (Stages 1-8), ml_model manifest, YARA Stage 2, and AI Chat tests."""

from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.ai_chat import validate_chat_response
from backend.app import create_app
from backend.egress_guard import EgressBlockedError, assert_loopback_url
from backend.evidence_collector import EvidenceCollector
from backend.incident_investigator import investigate_incident
from backend.yara_engine import YaraRuleManager, YaraScanner


def test_ml_model_manifest_byte_for_byte_unchanged():
    manifest_path = Path("docs/offline/ml_model_manifest.json")
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for rel_path, expected_hash in manifest.items():
        p = Path(rel_path)
        assert p.exists(), f"Missing ml_model file: {rel_path}"
        actual_hash = hashlib.sha256(p.read_bytes()).hexdigest()
        assert actual_hash == expected_hash, f"ml_model hash drift on {rel_path}"


def test_egress_guard_blocks_non_loopback_and_allows_loopback():
    assert assert_loopback_url("http://127.0.0.1:11434/api/generate").startswith("http://127.0.0.1")
    with pytest.raises(EgressBlockedError):
        assert_loopback_url("https://api.openai.com/v1/chat/completions")


def test_stage3_never_calls_external_llm_in_offline_mode(monkeypatch):
    monkeypatch.setenv("ARGUS_OFFLINE_MODE", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-dummy")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-dummy")

    bundle = {
        "stage": "evidence_collection",
        "collected_at": "2026-12-04T00:00:00Z",
        "filesystem": {"count": 15, "events": [{"file_path": "a.locked", "event_type": "renamed"}]},
        "processes": {"count": 1, "processes": [{"pid": 100, "cmdline": ["vssadmin", "delete", "shadows"]}]},
        "network": {"count": 0, "connections": []},
        "windows_event_logs": {"events": []},
        "correlations": {"correlated_pids": [100], "external_connections_count": 0},
    }
    res = investigate_incident(bundle)
    assert res["analysis_source"] == "heuristic_fallback"
    assert res["rulebook_version"] == "rulebook_v1"


def test_stage2_yara_wiring_scans_filesystem_events(tmp_path):
    rule = tmp_path / "sim.yar"
    rule.write_text('rule Sim_Test { strings: $s = "SIM_RANSOM" condition: $s }', encoding="utf-8")
    mgr = YaraRuleManager()
    mgr.load_rule_files([rule])
    scanner = YaraScanner(rule_manager=mgr)

    sample = tmp_path / "note.txt"
    sample.write_text("SIM_RANSOM payload", encoding="utf-8")

    ec = EvidenceCollector()
    with patch("backend.yara_engine.default_yara_scanner", scanner), patch(
        "backend.evidence_collector.psutil.process_iter", return_value=[]
    ), patch("backend.evidence_collector.psutil.net_connections", return_value=[]), patch(
        "backend.evidence_collector.sys.platform", "linux"
    ):
        bundle = ec.collect_evidence_bundle(filesystem_events=[{"file_path": str(sample), "event_type": "created"}])

    assert bundle["yara_scans"]["performed"] is True
    assert bundle["yara_scans"]["matches_count"] == 1
    assert bundle["yara_scans"]["matches"][0]["rule_name"] == "Sim_Test"


def test_offline_stages_1_to_8_with_non_loopback_sockets_blocked():
    real_connect = socket.socket.connect

    def _guarded_connect(self, address):
        host = address[0] if isinstance(address, tuple) and address else ""
        if host not in ("127.0.0.1", "localhost", "::1", ""):
            raise OSError(f"Blocked non-loopback socket connect to {host!r}")
        return real_connect(self, address)

    app = create_app()
    client = app.test_client()

    with patch.object(socket.socket, "connect", _guarded_connect):
        inc = client.post(
            "/api/incidents",
            json={
                "incident_id": "INC-OFFLINE-E2E",
                "severity": "high",
                "confidence": 0.85,
                "affected_endpoints": ["WIN-LOCAL"],
                "evidence_ref": {"sha256_integrity_hash": "c" * 64},
            },
        ).get_json()
        assert inc["incident_id"] == "INC-OFFLINE-E2E"

        # Chat works cleanly when Ollama is offline (returns assistant_unavailable, never 500)
        chat_resp = client.post(
            "/api/incidents/INC-OFFLINE-E2E/chat",
            json={"question": "What happened?"},
        )
        assert chat_resp.status_code == 200
        chat_data = chat_resp.get_json()
        assert chat_data["advisory_only"] is True
        assert chat_data["assistant_available"] is False
        assert "INC-OFFLINE-E2E" in chat_data["answer"]


def test_chat_output_validator_flags_fabricated_ids_and_shell_commands():
    res = validate_chat_response(
        "Check INC-FAKE-999 and EV-FAKE-1, then run powershell.exe -Command Stop-Process -Id 10",
        valid_incident_ids=["INC-REAL-1"],
        valid_evidence_ids=["EV-REAL-1"],
    )
    assert res["valid"] is False
    assert res["fabricated_incident_ids"] == ["INC-FAKE-999"]
    assert res["fabricated_evidence_ids"] == ["EV-FAKE-1"]
    assert len(res["shell_command_warnings"]) == 1
