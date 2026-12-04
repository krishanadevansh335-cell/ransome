"""Unit tests for Stage 2 EvidenceCollector and POST /api/evidence/collect."""

from __future__ import annotations

import socket
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil

from backend.app import create_app
from backend.evidence_collector import EvidenceCollector


class TestEvidenceCollector(unittest.TestCase):
    def setUp(self) -> None:
        self.collector = EvidenceCollector()

    def test_collect_processes_lineage_and_access_denied_resilience(self) -> None:
        p1 = MagicMock()
        p1.info = {"pid": 100, "ppid": 1, "name": "explorer.exe", "exe": "C:\\Windows\\explorer.exe", "cmdline": [], "create_time": 1700000000.0, "username": "user"}
        p2 = MagicMock()
        p2.info = {"pid": 200, "ppid": 100, "name": "evil.exe", "exe": "C:\\Temp\\evil.exe", "cmdline": ["evil.exe", "--enc"], "create_time": 1700000010.0, "username": "user"}
        p3 = MagicMock()
        type(p3).info = property(lambda self: (_ for _ in ()).throw(psutil.AccessDenied(pid=300)))

        with patch("backend.evidence_collector.psutil.process_iter", return_value=[p1, p2, p3]):
            res = self.collector.collect_processes(limit=10)

        self.assertEqual(res["count"], 2)
        self.assertEqual(res["children_by_pid"][100], [200])

    def test_collect_network_connections_serialization(self) -> None:
        conn = SimpleNamespace(
            pid=200,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="192.168.1.10", port=50000),
            raddr=SimpleNamespace(ip="10.0.0.5", port=443),
            status="ESTABLISHED",
        )
        with patch("backend.evidence_collector.psutil.net_connections", return_value=[conn]):
            res = self.collector.collect_network_connections()

        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["connections"][0]["type"], "TCP")
        self.assertEqual(res["connections"][0]["raddr"], "10.0.0.5:443")

    def test_windows_event_logs_non_windows_and_unprivileged_fallback(self) -> None:
        with patch("backend.evidence_collector.sys.platform", "linux"):
            res = self.collector.collect_windows_event_logs()
            self.assertFalse(res["supported"])
            self.assertEqual(res["status"], "unavailable")
            self.assertEqual(res["events"], [])

        with patch("backend.evidence_collector.sys.platform", "win32"), patch(
            "backend.evidence_collector.subprocess.run",
            side_effect=PermissionError("Access is denied"),
        ):
            res = self.collector.collect_windows_event_logs(channels=["Security"])
            self.assertTrue(res["supported"])
            self.assertEqual(res["status"], "partial_unprivileged")
            self.assertEqual(res["events"], [])

    def test_post_evidence_collect_endpoint(self) -> None:
        app = create_app()
        client = app.test_client()

        p_mock = MagicMock()
        p_mock.info = {"pid": 4242, "ppid": 1, "name": "sim.exe", "exe": "C:\\Temp\\sim.exe", "cmdline": [], "create_time": 1700000000.0, "username": "user"}

        with patch("backend.evidence_collector.psutil.process_iter", return_value=[p_mock]), patch(
            "backend.evidence_collector.psutil.net_connections", return_value=[]
        ), patch("backend.evidence_collector.sys.platform", "linux"):
            resp = client.post(
                "/api/evidence/collect",
                json={"target_pids": [4242], "lookback_minutes": 10, "max_events": 20},
            )

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["stage"], "evidence_collection")
        self.assertIn("endpoint", data)
        self.assertIn("processes", data)
        self.assertIn("network", data)
        self.assertIn("windows_event_logs", data)
        self.assertIn(4242, data["correlations"]["correlated_pids"])
        self.assertEqual(len(data["correlations"]["suspicious_processes"]), 1)
        self.assertEqual(data["correlations"]["external_connections_count"], 0)


if __name__ == "__main__":
    unittest.main()
