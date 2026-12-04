"""
Direct backend manual diagnostic test for native Windows desktop notifications.
Executes outside React/Vite to verify Python -> Windows Notification Center integration directly.
"""

import os
import sys
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

from backend.windows_notifications import windows_notification_service


def test_direct_manual_notification():
    print("============================================================")
    print("  RansomGuard AI — Direct Windows Notification Diagnostic")
    print("============================================================")
    print("Triggering native Windows desktop security toast...")

    res = windows_notification_service.send_diagnostic_test()
    print("Dispatch Result:", res)

    if res.get("notification_sent") or res.get("success"):
        print("\n[PASS] Windows notification successfully delivered to Windows Notification Center.")
        print("Provider:", res.get("provider"))
    else:
        print("\n[FAIL] Notification delivery failed:", res.get("error"))

    assert res.get("notification_sent") is True
    print("\nDIRECT WINDOWS NOTIFICATION: PASS")


if __name__ == "__main__":
    test_direct_manual_notification()
