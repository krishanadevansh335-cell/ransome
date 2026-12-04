"""T1.5 tests: ResolutionVerifier live psutil/monitor_service polling and caller override marking."""

from __future__ import annotations

from unittest.mock import patch

from backend.resolution_verifier import resolution_verifier


def test_t1_5_live_pid_running_yields_verification_failed():
    incident = {
        "incident_id": "INC-T15-LIVE",
        "investigation_summary": {"indicators_of_compromise": {"pids": [4242]}},
        "response_actions": [{"executed_at": "2026-12-04T00:00:00Z"}],
    }
    with patch("backend.resolution_verifier.psutil.pid_exists", return_value=True), patch(
        "backend.monitor.monitor_service.get_events", return_value=[]
    ):
        res = resolution_verifier.verify_resolution(incident=incident, containment_confirmed=True)

    assert res["verification_status"] == "VERIFICATION_FAILED"
    assert res["verification_source"] == "live_polling"
    assert res["residual_malicious_pids"] == [4242]
    assert res["overrides_applied"] == {"active_malicious_pids": False, "post_containment_fs_events": False}


def test_t1_5_exited_pid_and_no_post_events_yields_verified_resolved():
    incident = {
        "incident_id": "INC-T15-CLEAN",
        "investigation_summary": {"indicators_of_compromise": {"pids": [4242]}},
        "response_actions": [{"executed_at": "2026-12-04T12:00:00Z"}],
    }
    # Pre-containment event (timestamp < cutoff) should be ignored
    pre_event = [{"timestamp": "2026-12-04T11:00:00Z", "file_path": "old.txt"}]
    with patch("backend.resolution_verifier.psutil.pid_exists", return_value=False), patch(
        "backend.monitor.monitor_service.get_events", return_value=pre_event
    ):
        res = resolution_verifier.verify_resolution(incident=incident, containment_confirmed=True)

    assert res["verification_status"] == "VERIFIED_RESOLVED"
    assert res["verification_source"] == "live_polling"
    assert res["residual_malicious_pids"] == []
    assert res["residual_fs_events"] == 0


def test_t1_5_caller_override_is_explicitly_marked():
    res = resolution_verifier.verify_resolution(
        incident={"incident_id": "INC-OVR"},
        post_containment_fs_events=[],
        active_malicious_pids=[999],
        containment_confirmed=True,
    )
    assert res["verification_status"] == "VERIFICATION_FAILED"
    assert res["verification_source"] == "caller_override"
    assert res["overrides_applied"] == {"active_malicious_pids": True, "post_containment_fs_events": True}
