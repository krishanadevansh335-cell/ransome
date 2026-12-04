"""
Unit and integration tests for native Windows desktop notifications in RansomGuard AI.
Tests deduplication, cooldown, escalation, settings filtering, and graceful error handling.
"""

import os
import sys
import time
import pytest

WORKSPACE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, WORKSPACE)

from backend.windows_notifications import WindowsNotificationService, SEVERITY_ORDER


def test_windows_notification_settings_filtering():
    service = WindowsNotificationService(default_cooldown_seconds=10.0)

    # 1. NONE setting suppresses everything except diagnostics if specified
    alert = {
        "alert_id": "TEST-1",
        "prediction": "RANSOMWARE",
        "risk_level": "CRITICAL",
        "severity": "CRITICAL",
        "risk_score": 95.0,
    }
    should_send, reason = service.should_notify(alert, notification_preference="NONE")
    assert should_send is False
    assert "NONE" in reason

    # 2. ALERTS_ONLY suppresses low risk info
    low_alert = {
        "alert_id": "TEST-2",
        "prediction": "SAFE",
        "risk_level": "LOW",
        "severity": "INFO",
        "risk_score": 5.0,
    }
    should_send, reason = service.should_notify(low_alert, notification_preference="ALERTS_ONLY")
    assert should_send is False
    assert "ALERTS_ONLY" in reason

    # 3. ALERTS_ONLY allows HIGH / CRITICAL
    high_alert = {
        "alert_id": "TEST-3",
        "prediction": "RANSOMWARE",
        "risk_level": "HIGH",
        "severity": "ALERT",
        "risk_score": 80.0,
    }
    should_send, reason = service.should_notify(high_alert, notification_preference="ALERTS_ONLY")
    assert should_send is True


def test_windows_notification_deduplication_and_cooldown():
    service = WindowsNotificationService(default_cooldown_seconds=5.0)

    alert_a = {
        "alert_id": "INCIDENT-101",
        "prediction": "SUSPICIOUS",
        "risk_level": "GUARDED",
        "severity": "WARNING",
        "risk_score": 40.0,
        "reasons": ["High rename activity"],
    }

    # First dispatch should be permitted
    should_send_1, _ = service.should_notify(alert_a, notification_preference="ALL")
    assert should_send_1 is True

    # Immediate duplicate of same alert should be suppressed
    should_send_2, reason_2 = service.should_notify(alert_a, notification_preference="ALL")
    assert should_send_2 is False
    assert "Duplicate alert suppressed" in reason_2 or "Cooldown active" in reason_2

    # Escalation to CRITICAL should immediately break cooldown and notify
    escalated_alert = {
        "alert_id": "INCIDENT-101",
        "prediction": "RANSOMWARE",
        "risk_level": "CRITICAL",
        "severity": "CRITICAL",
        "risk_score": 90.0,
        "reasons": ["Entropy spike and mass rename"],
    }
    should_send_3, reason_3 = service.should_notify(escalated_alert, notification_preference="ALL")
    assert should_send_3 is True
    assert "eligible" in reason_3


def test_windows_notification_diagnostic_test():
    service = WindowsNotificationService()
    diag_res = service.send_diagnostic_test()
    assert "status" in diag_res
    assert diag_res["notification_sent"] is True
