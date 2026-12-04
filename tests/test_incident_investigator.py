"""Unit tests for Stage 3 IncidentInvestigator and POST /api/investigate."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from backend.app import create_app
from backend.incident_investigator import (
    build_investigation_context,
    investigate_incident,
)


def _sample_bundle() -> dict:
    return {
        "stage": "evidence_collection",
        "endpoint": {"hostname": "WIN-TEST-01", "platform": "Windows-10"},
        "trigger_event": {"pid": 200, "file_path": "C:\\Users\\test\\doc.locked"},
        "filesystem": {
            "count": 12,
            "events": [{"pid": 200, "file_path": "C:\\Users\\test\\doc.locked", "event_type": "renamed"}],
        },
        "processes": {
            "count": 3,
            "processes": [
                {"pid": 100, "ppid": 1, "name": "explorer.exe", "exe": "C:\\Windows\\explorer.exe", "cmdline": []},
                {"pid": 200, "ppid": 100, "name": "evil.exe", "exe": "C:\\Temp\\evil.exe", "cmdline": ["evil.exe", "vssadmin delete shadows"]},
                {"pid": 999, "ppid": 1, "name": "idle.exe", "exe": "C:\\Windows\\System32\\idle.exe", "cmdline": []},
            ],
            "children_by_ppid": {100: [200]},
        },
        "network": {
            "count": 2,
            "connections": [
                {"pid": 200, "type": "TCP", "laddr": "10.0.0.2:50000", "raddr": "198.51.100.10:443", "status": "ESTABLISHED"},
                {"pid": 999, "type": "TCP", "laddr": "127.0.0.1:8000", "raddr": "127.0.0.1:8001", "status": "LISTEN"},
            ],
        },
        "windows_event_logs": {
            "events": [
                {"channel": "Security", "event_id": 4728, "severity": "high"},
                {"channel": "System", "event_id": 1000, "severity": "info"},
            ]
        },
        "correlations": {
            "correlated_pids": [200],
            "suspicious_processes": [{"pid": 200, "name": "evil.exe", "exe": "C:\\Temp\\evil.exe"}],
            "external_connections_count": 1,
        },
    }


class TestIncidentInvestigator(unittest.TestCase):
    def test_build_investigation_context_prunes_noise(self) -> None:
        ctx = build_investigation_context(_sample_bundle())
        retained_pids = {p["pid"] for p in ctx["retained_processes"]}
        self.assertIn(200, retained_pids)
        self.assertIn(100, retained_pids)  # parent of 200
        self.assertNotIn(999, retained_pids)  # unrelated idle process pruned
        self.assertEqual(len(ctx["retained_connections"]), 1)
        self.assertEqual(ctx["retained_connections"][0]["pid"], 200)
        self.assertEqual(len(ctx["high_signal_event_logs"]), 1)

    def test_investigate_incident_with_mocked_llm(self) -> None:
        mock_llm = lambda _ctx: {
            "verdict": "confirmed_ransomware",
            "confidence_score": 0.94,
            "severity": "critical",
            "attack_chain_summary": "evil.exe spawned from explorer.exe and encrypted files.",
            "mitre_techniques": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
            "indicators_of_compromise": {"pids": [200], "exe_paths": ["C:\\Temp\\evil.exe"]},
            "recommended_containment": ["Isolate host", "Kill PID 200"],
            "confirmed_facts": ["12 files renamed"],
            "ai_hypotheses": ["Likely LockBit variant"],
        }
        report = investigate_incident(_sample_bundle(), llm_client=mock_llm)
        self.assertEqual(report["analysis_source"], "llm")
        self.assertEqual(report["verdict"], "confirmed_ransomware")
        self.assertEqual(report["confidence_score"], 0.94)
        self.assertEqual(report["severity"], "critical")

    def test_investigate_incident_heuristic_fallback(self) -> None:
        def failing_llm(_ctx):
            raise RuntimeError("LLM unreachable")

        report = investigate_incident(_sample_bundle(), llm_client=failing_llm)
        self.assertEqual(report["analysis_source"], "heuristic_fallback")
        self.assertEqual(report["verdict"], "confirmed_ransomware")
        self.assertEqual(report["severity"], "critical")
        self.assertGreaterEqual(report["confidence_score"], 0.75)

    def test_post_investigate_endpoint(self) -> None:
        app = create_app()
        client = app.test_client()
        with patch("backend.routes.investigation_routes.investigate_incident") as mock_inv:
            mock_inv.return_value = {"stage": "incident_investigation", "verdict": "suspicious_activity"}
            resp = client.post("/api/investigate", json={"evidence_bundle": _sample_bundle()})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["verdict"], "suspicious_activity")


if __name__ == "__main__":
    unittest.main()
