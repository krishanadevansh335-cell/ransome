"""
Native Windows Desktop Security Notification Service for RansomGuard AI.
Delivers genuine Windows 10/11 Toast & Action Center notifications for elevated security alerts.

Architecture & Design:
- Primary Provider: Native Windows Toast via `winotify` (compatible with Windows 10 and Windows 11).
- Registered AUMID: Ensures Windows App ID is recognized in Windows Notification Center settings.
- Deduplication & Cooldown: Prevents notification floods (30s cooldown) while immediately passing escalations.
- Preferences Integration: Strictly honors 'notification_preference' (ALL, ALERTS_ONLY, NONE).
- Safe Failure Isolation: Notification failures are safely logged and NEVER crash backend/watchdog/ML threads.
- Comprehensive Diagnostics: Exposes complete provider attempt details for inspection.
"""

from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
import winreg
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

# Severity hierarchy for escalation tracking
SEVERITY_ORDER = {
    "INFO": 1,
    "LOW": 1,
    "GUARDED": 2,
    "WARNING": 2,
    "ALERT": 3,
    "HIGH": 3,
    "CRITICAL": 4,
}

APP_ID = "RansomGuard AI Protection"


def ensure_aumid_registered() -> None:
    """Registers RansomGuard Application ID in Windows CurrentUser Notification Settings registry."""
    try:
        key_path = rf"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\{APP_ID}"
        k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path)
        winreg.SetValueEx(k, "ShowInActionCenter", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "Enabled", 0, winreg.REG_DWORD, 1)
        winreg.CloseKey(k)
    except Exception as err:
        logger.debug("Registry AUMID setup note: %s", err)


class WindowsNotificationService:
    """Manages native Windows desktop security notifications."""

    def __init__(self, default_cooldown_seconds: float = 30.0) -> None:
        self.default_cooldown_seconds = default_cooldown_seconds
        self._lock = threading.Lock()
        self._last_notified_state: dict[str, Any] = {}
        self._last_notified_timestamp: float = 0.0
        ensure_aumid_registered()

    def should_notify(self, alert_data: dict, notification_preference: str = "ALL") -> Tuple[bool, str]:
        """
        Evaluate if a Windows desktop notification should be dispatched based on
        notification preferences and deduplication/cooldown state.
        Returns: (should_send: bool, reason: str)
        """
        pref = str(notification_preference or "ALL").upper().strip()
        if pref == "NONE":
            return False, "Notifications disabled in settings (notification_preference = NONE)"

        severity = str(alert_data.get("severity") or "INFO").upper()
        risk_level = str(alert_data.get("risk_level") or "LOW").upper()
        decision = str(alert_data.get("decision") or "").upper()
        alert_id = str(alert_data.get("alert_id") or "")

        # For ALERTS_ONLY, suppress INFO / LOW notifications unless diagnostic
        if pref == "ALERTS_ONLY" and severity in ("INFO", "LOW") and risk_level == "LOW" and not alert_data.get("is_diagnostic"):
            return False, f"Suppressed under ALERTS_ONLY setting (severity: {severity}, risk_level: {risk_level})"

        # Do not notify on benign baseline / zero-risk info if not deemed an alert
        if severity == "INFO" and risk_level == "LOW" and not decision.startswith("CONTAIN") and not alert_data.get("is_diagnostic"):
            return False, "Benign low-risk state does not trigger desktop security popup."

        now = time.time()
        with self._lock:
            last_alert_id = self._last_notified_state.get("alert_id")
            last_severity = self._last_notified_state.get("severity", "INFO")
            last_risk_level = self._last_notified_state.get("risk_level", "LOW")
            last_score = float(self._last_notified_state.get("risk_score", 0.0))
            last_time = self._last_notified_timestamp

            curr_score = float(alert_data.get("risk_score") or 0.0)
            curr_sev_rank = SEVERITY_ORDER.get(severity, 1)
            last_sev_rank = SEVERITY_ORDER.get(last_severity, 1)

            # Check if this is an immediate escalation
            is_escalation = (curr_sev_rank > last_sev_rank) or (curr_score >= last_score + 15.0)

            # If identical alert_id and not escalated
            if alert_id and alert_id == last_alert_id and not is_escalation and not alert_data.get("is_diagnostic"):
                return False, f"Duplicate alert suppressed (alert_id: {alert_id})"

            # If same risk level / severity within cooldown period
            elapsed = now - last_time
            if elapsed < self.default_cooldown_seconds and not is_escalation and not alert_data.get("is_diagnostic"):
                return False, f"Cooldown active ({elapsed:.1f}s < {self.default_cooldown_seconds}s) for {risk_level}/{severity}"

            # Update recorded state
            self._last_notified_state = {
                "alert_id": alert_id,
                "severity": severity,
                "risk_level": risk_level,
                "risk_score": curr_score,
                "decision": decision,
            }
            self._last_notified_timestamp = now

        return True, "Notification eligible"

    def send_security_notification(
        self,
        alert_data: dict,
        notification_preference: str = "ALL"
    ) -> dict:
        """
        Dispatches a native Windows desktop security notification.
        Consumes the existing alert object without modifying decisions.
        Returns a structured result dictionary.
        """
        try:
            should_send, reason = self.should_notify(alert_data, notification_preference)
            if not should_send:
                logger.debug("Windows notification skipped: %s", reason)
                return {
                    "success": False,
                    "notification_sent": False,
                    "reason": reason,
                    "provider": None,
                    "error": None,
                    "attempts": []
                }

            title, body, urgency = self._format_notification_content(alert_data)
            logger.info("Dispatching Native Windows Toast: %s | %s", title, body)

            # Attempt delivery via winotify (preferred native Win10/Win11 toast provider)
            disp_result = self._dispatch_toast(title, body, urgency)
            return disp_result

        except Exception as err:
            logger.exception("Failed in send_security_notification: %s", err)
            return {
                "success": False,
                "notification_sent": False,
                "provider": None,
                "error": str(err),
                "attempts": []
            }

    def _format_notification_content(self, alert_data: dict) -> Tuple[str, str, str]:
        """Formats the title and body from the real alert payload while preserving privacy."""
        if alert_data.get("is_diagnostic"):
            return (
                "RansomGuard AI — Security Test Alert",
                "Desktop security notifications are working correctly.\nSystem status: OPERATIONAL",
                "normal"
            )

        classification = str(alert_data.get("prediction") or alert_data.get("classification") or "SAFE").upper()
        risk_level = str(alert_data.get("risk_level") or "LOW").upper()
        severity = str(alert_data.get("severity") or "INFO").upper()
        score = alert_data.get("risk_score")
        score_str = f"{float(score):.1f}/100" if score is not None else "N/A"
        reasons = alert_data.get("reasons", [])

        if classification == "RANSOMWARE" or risk_level == "CRITICAL" or severity == "CRITICAL":
            title = "🚨 RansomGuard — Ransomware Detected"
            urgency = "high"
            body = (
                f"Critical threat behavior detected.\n"
                f"Risk Level: {risk_level} (Score: {score_str})\n"
                f"Action: Immediate containment recommended."
            )
        elif risk_level in ("HIGH", "GUARDED") or severity in ("ALERT", "WARNING"):
            title = "⚠️ RansomGuard — Suspicious Activity"
            urgency = "normal"
            reason_snippet = f"\nTrigger: {reasons[0]}" if reasons else ""
            body = (
                f"Suspicious filesystem behavior detected.\n"
                f"Risk Level: {risk_level} (Score: {score_str}){reason_snippet}\n"
                f"Open RansomGuard for details."
            )
        else:
            title = "🛡️ RansomGuard — Security Notice"
            urgency = "low"
            body = (
                f"Security event recorded.\n"
                f"Status: {classification} · Risk Level: {risk_level}"
            )

        return title, body, urgency

    def _dispatch_toast(self, title: str, body: str, urgency: str = "normal") -> dict:
        """Executes native Windows Toast Notification via winotify."""
        attempts = []

        # Primary: winotify
        try:
            from winotify import Notification, audio
            toast = Notification(
                app_id=APP_ID,
                title=title,
                msg=body,
                duration="short" if urgency != "high" else "long"
            )
            toast.set_audio(audio.Default, loop=False)
            toast.show()
            attempts.append({"provider": "winotify", "success": True, "error": None})
            return {
                "success": True,
                "notification_sent": True,
                "provider": "winotify (Native Windows Toast)",
                "platform": "Windows",
                "attempts": attempts,
                "error": None
            }
        except Exception as err:
            logger.warning("winotify dispatch error: %s", err)
            attempts.append({"provider": "winotify", "success": False, "error": str(err)})

        # Fallback: WinRT PowerShell runner
        try:
            clean_title = title.replace("'", "''").replace('"', '`"')
            clean_body = body.replace("'", "''").replace('"', '`"')
            ps_cmd = (
                f"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
                f"[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; "
                f"$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; "
                f"$xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>{clean_title}</text><text>{clean_body}</text></binding></visual></toast>'); "
                f"$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); "
                f"$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{APP_ID}'); "
                f"$notifier.Show($toast);"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=4,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            )
            if proc.returncode == 0:
                attempts.append({"provider": "WinRT PowerShell Toast", "success": True, "error": None})
                return {
                    "success": True,
                    "notification_sent": True,
                    "provider": "WinRT PowerShell Toast",
                    "platform": "Windows",
                    "attempts": attempts,
                    "error": None
                }
            else:
                err_msg = proc.stderr.strip() or f"Exit code {proc.returncode}"
                attempts.append({"provider": "WinRT PowerShell Toast", "success": False, "error": err_msg})
                return {
                    "success": False,
                    "notification_sent": False,
                    "provider": "WinRT PowerShell Toast",
                    "platform": "Windows",
                    "attempts": attempts,
                    "error": err_msg
                }
        except Exception as err:
            logger.exception("PowerShell toast delivery failed: %s", err)
            attempts.append({"provider": "WinRT PowerShell Toast", "success": False, "error": str(err)})
            return {
                "success": False,
                "notification_sent": False,
                "provider": "WinRT PowerShell Toast",
                "platform": "Windows",
                "attempts": attempts,
                "error": str(err)
            }

    def send_diagnostic_test(self) -> dict:
        """Sends a harmless test notification to verify Windows desktop integration."""
        test_alert = {
            "alert_id": "DIAGNOSTIC-TEST-" + str(int(time.time())),
            "is_diagnostic": True,
            "prediction": "SAFE",
            "risk_level": "LOW",
            "severity": "INFO",
            "risk_score": 0.0,
            "title": "Notification Test",
            "message": "Windows desktop notifications are working correctly.",
            "decision": "NO_RANSOMWARE_DECISION",
            "recommended_action": "RECORD",
            "timestamp": time.time(),
        }
        res = self.send_security_notification(test_alert, notification_preference="ALL")
        sent = bool(res.get("notification_sent") or res.get("success"))
        return {
            "status": "success" if sent else "failed",
            "success": sent,
            "notification_sent": sent,
            "desktop_notification_sent": sent,
            "provider": res.get("provider"),
            "attempts": res.get("attempts", []),
            "message": "Windows desktop notification dispatched." if sent else f"Notification failed: {res.get('error') or res.get('reason')}",
            "error": res.get("error")
        }


# Global singleton instance
windows_notification_service = WindowsNotificationService()
