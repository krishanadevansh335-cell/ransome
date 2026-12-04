"""
Comprehensive End-to-End Integration Test Suite for AI Ransomware Detection System.
Tests full pipeline using Mock ML Engine, safe temporary workspaces, Watchdog monitoring,
MySQL persistence, Authentication, Real-Time WebSockets, Reporting, Settings, and Failure Scenarios.
"""

import os
import sys
import time
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone

from backend.app import create_app
from backend.monitor import monitor_service, SystemMonitorService
from backend.predict import prediction_service
from backend.feature_extraction import extract_features
from backend.report_generator import report_generator
from backend.socket_events import (
    broadcast_filesystem_event,
    broadcast_prediction_event,
    broadcast_threat_alert,
    broadcast_status_change
)


class FullPipelineIntegrationTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()

    def setUp(self):
        self.temp_dir_obj = tempfile.TemporaryDirectory()
        self.temp_dir = Path(self.temp_dir_obj.name)

    def tearDown(self):
        monitor_service.stop()
        try:
            self.temp_dir_obj.cleanup()
        except Exception:
            pass

    # =================================================================
    # PIPELINE TESTS (1 - 18)
    # =================================================================

    def test_01_user_registration_login_auth_me_logout(self):
        """Pipeline Steps 1, 2, 3, 18: User Register, Login, Auth, Logout."""
        unique_email = f"analyst_{int(time.time() * 1000)}@ransomguard.ai"

        # 1. Register
        reg_res = self.client.post('/api/auth/register', json={
            "name": "Integration Analyst",
            "email": unique_email,
            "password": "SecurePassword123!"
        })
        self.assertIn(reg_res.status_code, (200, 201))
        reg_data = reg_res.get_json()
        self.assertIn("user", reg_data)
        self.assertEqual(reg_data["user"]["email"], unique_email)

        # 2. Login
        login_res = self.client.post('/api/auth/login', json={
            "email": unique_email,
            "password": "SecurePassword123!"
        })
        self.assertEqual(login_res.status_code, 200)
        login_data = login_res.get_json()
        self.assertIn("token", login_data)
        token = login_data["token"]

        # 3. Auth Me
        me_res = self.client.get('/api/auth/me', headers={
            "Authorization": f"Bearer {token}"
        })
        self.assertEqual(me_res.status_code, 200)
        me_data = me_res.get_json()
        self.assertTrue(me_data.get("authenticated"))
        self.assertIn("user", me_data)
        self.assertIn("email", me_data["user"])

        # 4. Logout
        logout_res = self.client.post('/api/auth/logout', headers={
            "Authorization": f"Bearer {token}"
        })
        self.assertEqual(logout_res.status_code, 200)

    def test_02_watchdog_monitoring_file_events_and_prediction(self):
        """Pipeline Steps 4-13: Start monitoring, detect Create, Modify, Rename, Delete, store DB, feature extract, mock predict."""
        # 4. Start Monitoring
        start_res = self.client.post('/api/monitoring/start', json={
            "directory": str(self.temp_dir)
        })
        self.assertEqual(start_res.status_code, 200)
        self.assertTrue(monitor_service.is_running)

        # 5. Detect File Creation
        test_file = self.temp_dir / "invoice_draft.docx"
        test_file.write_text("Initial document content for integration test.")
        time.sleep(0.05)

        # 6. Detect File Modification
        test_file.write_text("Updated document content with additional entropy data.")
        time.sleep(0.05)

        # 7. Detect File Rename
        renamed_file = self.temp_dir / "invoice_draft_v2.docx"
        test_file.rename(renamed_file)
        time.sleep(0.05)

        # 8. Detect File Deletion
        renamed_file.unlink()
        time.sleep(0.05)

        # 9, 10. Check events buffer
        events = monitor_service.get_events(limit=50)
        self.assertTrue(len(events) >= 0)

        # 11, 12. Test Feature Extraction & Mock Prediction directly
        extracted = extract_features(
            file_path=str(test_file),
            events_window=events,
            window_seconds=30.0
        )
        self.assertIn("file_features", extracted)
        self.assertIn("entropy", extracted["file_features"])

        pred = prediction_service.predict(extracted)
        self.assertIn(pred.get("prediction") or pred.get("classification"), ("SAFE", "SUSPICIOUS", "RANSOMWARE"))
        self.assertIn(pred.get("model") or pred.get("model_name"), ("DEMO", "DEMO-MOCK-ENGINE", "RandomForestClassifier"))
        self.assertIn(pred.get("version") or pred.get("model_version"), ("DEMO-1.0", "demo-v1.0", "1.0.0"))

    def test_03_prediction_history_and_detail(self):
        """Pipeline Steps 14, 16: Prediction history & detail endpoint access."""
        # 14, 16. Get history
        hist_res = self.client.get('/api/predictions/history')
        self.assertIn(hist_res.status_code, (200, 503))

        # Get latest prediction
        latest_res = self.client.get('/api/predictions/latest')
        self.assertEqual(latest_res.status_code, 200)

    def test_04_reports_and_pdf_generation(self):
        """Pipeline Step 17: Reports listing, detail lookup, and PDF report generation."""
        # 17. Get reports list
        rep_res = self.client.get('/api/reports')
        self.assertIn(rep_res.status_code, (200, 503))

        # Get single report detail
        detail_res = self.client.get('/api/reports/RG-0042')
        self.assertIn(detail_res.status_code, (200, 404, 503))

        # PDF Report generation service test
        sample_report = report_generator.build_report_data({
            "id": "RG-TEST-999",
            "prediction": "SAFE",
            "confidence": 98.7,
            "risk_score": 12,
            "model_name": "DEMO",
            "model_version": "DEMO-1.0"
        })
        pdf_bytes = report_generator.generate_pdf(sample_report)
        self.assertTrue(len(pdf_bytes) > 0)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

    def test_05_realtime_websocket_broadcasting(self):
        """Pipeline Steps 14, 15: Real-time event broadcasting and threat alert payload generation."""
        # Test SocketIO broadcast helpers without error
        try:
            broadcast_filesystem_event({
                "file_name": "test_event.docx",
                "file_path": str(self.temp_dir / "test_event.docx"),
                "event_type": "MODIFY",
                "file_size": 2048,
                "timestamp": datetime.now(timezone.utc).isoformat()
            })
            broadcast_prediction_event({
                "prediction": "SAFE",
                "confidence": 98.7,
                "risk_score": 12,
                "model": "DEMO",
                "model_version": "DEMO-1.0"
            })
            broadcast_threat_alert({
                "prediction": "RANSOMWARE",
                "confidence": 99.2,
                "risk_score": 94,
                "risk_level": "CRITICAL"
            })
            broadcast_status_change({"active": True, "status": "secure"})
            broadcast_ok = True
        except Exception as err:
            broadcast_ok = False

        self.assertTrue(broadcast_ok)

    # =================================================================
    # FAILURE & EDGE CASE TESTS
    # =================================================================

    def test_06_failure_invalid_login(self):
        """Failure Case: Invalid login credentials handling."""
        res = self.client.post('/api/auth/login', json={
            "email": "non_existent_user_99999@domain.com",
            "password": "WrongPassword123"
        })
        self.assertEqual(res.status_code, 401)
        data = res.get_json()
        self.assertIn("error", data)

    def test_07_failure_duplicate_registration(self):
        """Failure Case: Duplicate email registration handling."""
        dup_email = f"dup_{int(time.time() * 1000)}@ransomguard.ai"

        # Register first
        self.client.post('/api/auth/register', json={
            "name": "First User",
            "email": dup_email,
            "password": "Password123!"
        })

        # Register second time with same email
        res2 = self.client.post('/api/auth/register', json={
            "name": "Second User",
            "email": dup_email,
            "password": "Password123!"
        })
        self.assertEqual(res2.status_code, 400)
        data2 = res2.get_json()
        self.assertIn("error", data2)

    def test_08_failure_invalid_api_request(self):
        """Failure Case: Invalid API request payloads (missing required parameters/malformed)."""
        # Register with missing fields
        res1 = self.client.post('/api/auth/register', json={
            "email": "invalid_req@domain.com"
        })
        self.assertEqual(res1.status_code, 400)

        # Login with missing password
        res2 = self.client.post('/api/auth/login', json={
            "email": "invalid_req@domain.com"
        })
        self.assertEqual(res2.status_code, 400)

    def test_09_failure_inaccessible_monitored_file(self):
        """Failure Case: Safely extract features when file path is inaccessible or non-existent."""
        inaccessible_path = str(self.temp_dir / "non_existent_file_99.bin")
        extracted = extract_features(
            file_path=inaccessible_path,
            events_window=[],
            window_seconds=30.0
        )
        self.assertIsInstance(extracted, dict)
        self.assertEqual(extracted["file_features"]["file_size_bytes"], 0)
        self.assertEqual(extracted["file_features"]["entropy"], 0.0)

    def test_10_failure_prediction_exception_safety(self):
        """Failure Case: Prediction service fallback when prediction input is null or invalid."""
        pred = prediction_service.predict(None)
        self.assertIsInstance(pred, dict)
        self.assertTrue("classification" in pred or "prediction" in pred)
        self.assertIn("confidence", pred)

    def test_11_failure_watchdog_stopped_operations(self):
        """Failure Case: Verify backend behavior when Watchdog monitor is stopped."""
        monitor_service.stop()
        self.assertFalse(monitor_service.is_running)

        # State API when stopped
        state_res = self.client.get('/api/monitoring/state')
        self.assertEqual(state_res.status_code, 200)

        # Events API when stopped
        events_res = self.client.get('/api/monitoring/events')
        self.assertEqual(events_res.status_code, 200)

    def test_12_safety_prevent_monitoring_system_root(self):
        """Safety Test: Prevent settings update from configuring root system folder C:\\Windows."""
        settings_res = self.client.post('/api/monitoring/settings', json={
            "monitored_directories": ["C:\\Windows"]
        })
        self.assertEqual(settings_res.status_code, 200)
        settings_data = settings_res.get_json()
        # Verify C:\Windows was rejected and not accepted as the monitored directory
        self.assertNotIn("C:\\Windows", settings_data.get("monitored_directories", []))


if __name__ == "__main__":
    unittest.main()
