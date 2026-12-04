"""T1.3 tests: Stage 1 -> Stage 6 outbox orchestration, deduplication, and PARTIAL failure handling."""

from __future__ import annotations

from unittest.mock import patch

from backend.incident_manager import incident_manager
from backend.services.soar_outbox import SoarOutboxService


def test_t1_3_alert_chains_stage2_to_stage6_and_emits_incident_created():
    outbox = SoarOutboxService()
    payload = {
        "directory": "C:\\Users\\test\\watched",
        "classification": "RANSOMWARE",
        "severity": "CRITICAL",
        "filesystem_events": [{"file_path": "doc.locked", "event_type": "RENAMED"}],
        "trigger_event": {"classification": "RANSOMWARE"},
    }

    fake_bundle = {
        "stage": "evidence_collection",
        "collected_at": "2026-12-04T00:00:00Z",
        "sha256_integrity_hash": "a" * 64,
        "endpoint": {"hostname": "WIN-OUTBOX-01"},
        "filesystem": {"count": 12, "events": [{"file_path": "doc.locked"}]},
        "processes": {"count": 1, "processes": [{"pid": 100, "cmdline": ["vssadmin", "delete", "shadows"]}]},
        "network": {"count": 0, "connections": []},
        "windows_event_logs": {"count": 0, "events": []},
        "correlations": {"correlated_pids": [100], "external_connections_count": 0},
    }

    with patch("backend.evidence_collector.evidence_collector.collect_evidence_bundle", return_value=fake_bundle), patch(
        "backend.incident_investigator._default_openai_call", side_effect=RuntimeError("offline")
    ), patch("backend.socket_events.socketio.emit") as mock_emit, patch(
        "backend.incident_manager.IncidentManager._persist_to_db"
    ):
        enq = outbox.enqueue_alert(payload, process_async=False)
        assert enq["deduplicated"] is False
        res = outbox.process_job(enq["job_id"])

    assert res["status"] == "COMPLETED"
    inc = res["incident"]
    assert inc["evidence_ref"]["sha256_integrity_hash"] == "a" * 64
    assert inc["runbook_execution"]["runbook_id"] in ("ransomware_critical_containment", "suspicious_activity_triage")
    assert inc["investigation_summary"]["analysis_source"] == "heuristic_fallback"
    mock_emit.assert_called()
    emitted_events = [c.args[0] for c in mock_emit.call_args_list]
    assert "incident.created" in emitted_events

    # Duplicate alert within window returns same incident_id
    dup = outbox.enqueue_alert(payload, process_async=False)
    assert dup["deduplicated"] is True
    assert dup["incident_id"] == enq["incident_id"]
    incident_manager._incidents.pop(enq["incident_id"], None)


def test_t1_3_stage_failure_writes_audit_row_and_marks_partial():
    outbox = SoarOutboxService()
    payload = {
        "directory": "C:\\Users\\test\\fail_dir",
        "classification": "RANSOMWARE",
        "severity": "HIGH",
    }
    enq = outbox.enqueue_alert(payload, process_async=False)
    inc_id = enq["incident_id"]
    incident_manager._incidents.pop(inc_id, None)

    with patch("backend.evidence_collector.evidence_collector.collect_evidence_bundle", side_effect=RuntimeError("stage2 boom")), patch.object(
        outbox, "_write_audit_event"
    ) as mock_audit, patch("backend.incident_manager.IncidentManager._persist_to_db"):
        res = outbox.process_job(enq["job_id"])

    assert res["status"] == "PARTIAL"
    mock_audit.assert_called_once()
    assert mock_audit.call_args.kwargs["event_name"] == "STAGE_PIPELINE_FAILURE"
    stored = incident_manager.get_incident(inc_id)
    assert stored is not None
    assert stored["status"] == "PARTIAL"
    incident_manager._incidents.pop(inc_id, None)
