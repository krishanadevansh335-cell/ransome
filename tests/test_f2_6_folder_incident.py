"""F2.6 tests: opt-in idempotent Stage 6 incident creation from FolderCheckSession."""

from __future__ import annotations

from unittest.mock import patch

from backend.detection_service import FolderCheckSession
from backend.incident_manager import incident_manager


def _run_complete_with_guarded_triage(session: FolderCheckSession) -> dict:
    fake_result = {
        "events_observed": 20,
        "feature_count": 33,
        "features": {
            "average_entropy": 7.82,
            "maximum_entropy": 7.95,
            "files_renamed": 18,
            "renames_per_second": 3.6,
            "events_observed": 20,
        },
    }
    fake_record = {
        "prediction": {"performed": True, "classification": "SAFE", "confidence": 55.0},
        "risk_decision": {"risk_score": 45.0, "risk_level": "GUARDED", "decision": "MONITOR"},
        "alert": {"performed": False},
    }
    with patch.object(session.behavioral_window, "finalize", return_value=fake_result), patch(
        "backend.detection_service.UnifiedTelemetry"
    ) as mock_ut:
        mock_ut.return_value.build_and_save_record.return_value = fake_record
        session._complete()
    return session.to_dict()


def test_f2_6_disabled_by_default_creates_no_incident(tmp_path, monkeypatch):
    monkeypatch.delenv("ARGUS_FOLDER_CHECK_CREATES_INCIDENT", raising=False)
    sid = "qfc-f26-default-off"
    session = FolderCheckSession(sid, str(tmp_path), duration_seconds=5.0)
    data = _run_complete_with_guarded_triage(session)
    assert "incident_id" not in data
    assert incident_manager.get_incident(f"INC-QFC-{sid}") is None


def test_f2_6_opt_in_creates_single_idempotent_stage6_incident(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_FOLDER_CHECK_CREATES_INCIDENT", "true")
    sid = "qfc-f26-optin"
    expected_inc_id = f"INC-QFC-{sid}"
    incident_manager._incidents.pop(expected_inc_id, None)

    session = FolderCheckSession(sid, str(tmp_path), duration_seconds=5.0)
    with patch("backend.incident_manager.IncidentManager._persist_to_db"):
        data1 = _run_complete_with_guarded_triage(session)
        assert data1["incident_id"] == expected_inc_id

        # Second invocation with same session_id updates same incident (idempotent)
        inc_id_2 = session._create_stage6_incident("GUARDED")
        assert inc_id_2 == expected_inc_id

    stored = incident_manager.get_incident(expected_inc_id)
    assert stored is not None
    assert stored["ransomware_type"] == "Crypto-Ransomware"
    assert stored["evidence_ref"]["session_id"] == sid
    incident_manager._incidents.pop(expected_inc_id, None)
