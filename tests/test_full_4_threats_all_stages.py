"""
Parameterized End-to-End Verification Suite for ALL 4 Ransomware Categories
across ALL 8 ARGUS Stages (ml_model/ untouched, dry_run=True only).
"""

from __future__ import annotations

import os
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from backend.app import create_app
from backend.rulebook_engine import get_rulebook_for_type
from backend.triage_engine import classify_ransomware_type


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def _mock_proc(pid: int, name: str, exe: str, cmdline: list[str]):
    m = MagicMock()
    m.info = {
        "pid": pid,
        "ppid": 100,
        "name": name,
        "exe": exe,
        "cmdline": cmdline,
        "create_time": 1700000000.0,
        "username": "analyst",
    }
    return m


def _mock_conn(pid: int, ip: str, port: int):
    return SimpleNamespace(
        pid=pid,
        type=socket.SOCK_STREAM,
        laddr=SimpleNamespace(ip="10.0.0.5", port=52000),
        raddr=SimpleNamespace(ip=ip, port=port),
        status="ESTABLISHED",
    )


SCENARIOS = [
    {
        "type": "Crypto-Ransomware",
        "pid": 7101,
        "proc_name": "crypt_sim.exe",
        "cmdline": ["crypt_sim.exe", "--encrypt"],
        "conns": [],
        "win_events": [],
        "features": {"average_entropy": 7.9, "maximum_entropy": 7.99, "files_renamed": 25, "renames_per_second": 2.5},
        "mitre": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
    },
    {
        "type": "Locker Ransomware",
        "pid": 7202,
        "proc_name": "locker_sim.exe",
        "cmdline": ["reg add HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon /v Shell"],
        "conns": [],
        "win_events": [{"channel": "Security", "event_id": 13, "severity": "medium"}],
        "features": {"average_entropy": 4.1, "maximum_entropy": 4.8, "files_renamed": 0},
        "mitre": [{"id": "T1486", "name": "Data Encrypted for Impact"}],
    },
    {
        "type": "RaaS",
        "pid": 7303,
        "proc_name": "vssadmin.exe",
        "cmdline": ["vssadmin.exe", "delete", "shadows", "/all", "/quiet"],
        "conns": [],
        "win_events": [],
        "features": {"average_entropy": 5.5, "maximum_entropy": 6.2, "unique_directories": 4},
        "mitre": [{"id": "T1486", "name": "Data Encrypted for Impact"}, {"id": "T1490", "name": "Inhibit System Recovery"}],
    },
    {
        "type": "Modern / Double Extortion",
        "pid": 7404,
        "proc_name": "rclone.exe",
        "cmdline": ["rclone.exe", "copy", "C:\\Data", "c2remote:dump"],
        "conns_args": (7404, "198.51.100.77", 443),
        "win_events": [],
        "features": {"average_entropy": 5.2, "maximum_entropy": 6.0, "files_renamed": 2},
        "mitre": [{"id": "T1041", "name": "Exfiltration Over C2 Channel"}, {"id": "T1486", "name": "Data Encrypted for Impact"}],
    },
]


@pytest.mark.parametrize("sc", SCENARIOS, ids=[s["type"] for s in SCENARIOS])
def test_4_threats_end_to_end_all_8_stages(client, tmp_path, sc):
    # Stage 1: Simulate sandbox artifacts inside tmp_path
    if sc["type"] == "Crypto-Ransomware":
        for i in range(25):
            f = tmp_path / f"doc_{i}.txt.locked"
            f.write_bytes(os.urandom(256))
        (tmp_path / "README_TO_DECRYPT.txt").write_text("SIMULATED NOTE", encoding="utf-8")
        fs_events = [{"pid": sc["pid"], "file_path": str(tmp_path / "doc_0.txt.locked"), "event_type": "renamed"} for _ in range(12)]
    elif sc["type"] == "Locker Ransomware":
        hta = tmp_path / "lockscreen.hta"
        hta.write_text("<html>SIMULATED LOCKER</html>", encoding="utf-8")
        fs_events = [{"pid": sc["pid"], "file_path": str(hta), "event_type": "created"}]
    elif sc["type"] == "RaaS":
        for sub in ("Finance", "HR", "Backups"):
            d = tmp_path / sub
            d.mkdir(exist_ok=True)
            (d / "note.txt").write_text("RAAS AFFILIATE SIM", encoding="utf-8")
        fs_events = [{"pid": sc["pid"], "file_path": str(tmp_path / "Finance" / "note.txt"), "event_type": "created"} for _ in range(10)]
    else:
        staging = tmp_path / "exfil_staging.zip"
        staging.write_bytes(b"PK\x03\x04simulated-archive")
        fs_events = [{"pid": sc["pid"], "file_path": str(staging), "event_type": "created"} for _ in range(10)]

    # Stage 2: Evidence Collection & SHA-256 hash
    procs = [_mock_proc(sc["pid"], sc["proc_name"], f"C:\\Temp\\{sc['proc_name']}", sc["cmdline"])]
    conns = [_mock_conn(*sc["conns_args"])] if "conns_args" in sc else []
    with patch("backend.evidence_collector.psutil.process_iter", return_value=procs), patch(
        "backend.evidence_collector.psutil.net_connections", return_value=conns
    ), patch(
        "backend.evidence_collector.EvidenceCollector.collect_windows_event_logs",
        return_value={"supported": True, "status": "ok", "count": len(sc["win_events"]), "events": sc["win_events"], "errors": {}},
    ):
        ev_resp = client.post("/api/evidence/collect", json={"filesystem_events": fs_events, "target_pids": [sc["pid"]]})
    assert ev_resp.status_code == 200
    bundle = ev_resp.get_json()
    raw_hash = bundle["sha256_integrity_hash"]
    assert len(raw_hash) == 64

    # Stage 2/3 Identify & Respond: 4-Type Triage + Phased Rulebook
    triage = classify_ransomware_type(features=sc["features"], evidence_bundle=bundle)
    assert triage["ransomware_type"] == sc["type"]
    rulebook = get_rulebook_for_type(triage["ransomware_type"])
    assert set(rulebook["phases"].keys()) == {"Containment", "Isolation", "Recovery", "Reporting"}

    # Stage 3: AI Investigation (mocked LLM)
    mock_llm = lambda _ctx: {
        "verdict": "confirmed_ransomware",
        "confidence_score": 0.93,
        "severity": "critical",
        "attack_chain_summary": f"Simulated {sc['type']} attack chain.",
        "mitre_techniques": sc["mitre"],
        "indicators_of_compromise": {"pids": [sc["pid"]]},
        "recommended_containment": ["Isolate endpoint", f"Terminate PID {sc['pid']}"],
        "confirmed_facts": triage["matched_indicators"],
        "ai_hypotheses": [],
    }
    with patch("backend.incident_investigator._default_openai_call", side_effect=mock_llm):
        inv = client.post("/api/investigate", json={"evidence_bundle": bundle}).get_json()
    assert inv["verdict"] == "confirmed_ransomware"

    # Stage 4: Runbook selection & non-destructive execution
    rb_sel = client.post("/api/runbooks/select", json=inv).get_json()
    assert rb_sel["runbook_id"] == "ransomware_critical_containment"
    rb_exec = client.post(
        f"/api/runbooks/{rb_sel['execution_id']}/execute",
        json={"context": {"filesystem": bundle["filesystem"], "processes": bundle["processes"], "network": bundle["network"]}},
    ).get_json()
    assert rb_exec["status"] == "AWAITING_APPROVAL"

    # Stage 6: Create Incident Ticket
    inc_id = f"INC-4T-{sc['pid']}"
    inc = client.post(
        "/api/incidents",
        json={
            "incident_id": inc_id,
            "severity": inv["severity"],
            "confidence": inv["confidence_score"],
            "ransomware_type": triage["ransomware_type"],
            "affected_endpoints": [bundle["endpoint"]["hostname"]],
            "evidence_ref": bundle,
            "investigation_summary": inv,
            "runbook_execution": rb_exec,
        },
    ).get_json()
    assert inc["ransomware_type"] == sc["type"]

    # Stage 5: Approval gate & dry-run execution
    act = client.post(
        "/api/responses/recommend",
        json={
            "incident_id": inc_id,
            "action_type": "isolate_host",
            "target": bundle["endpoint"]["hostname"],
            "dry_run": True,
            "execution_id": rb_sel["execution_id"],
            "step_id": "recommend_isolation",
        },
    ).get_json()
    assert client.post(f"/api/responses/{act['action_id']}/execute").status_code == 403
    client.post(f"/api/responses/{act['action_id']}/approve", json={"approver": "soc_lead"})
    exe = client.post(f"/api/responses/{act['action_id']}/execute").get_json()
    assert exe["execution_status"] == "EXECUTED"
    assert exe["execution_result"]["mode"] == "simulated_dry_run"

    # Stage 7: Independent Resolution Verification
    ver = client.post(
        f"/api/incidents/{inc_id}/verify",
        json={"containment_confirmed": True, "active_malicious_pids": [], "post_containment_fs_events": []},
    ).get_json()
    assert ver["verification_status"] == "VERIFIED_RESOLVED"

    # Stage 8: Post-Incident Report
    rep = client.get(f"/api/incidents/{inc_id}/report").get_json()
    assert rep["incident_id"] == inc_id
    assert rep["evidence"]["sha256_integrity_hash"] == raw_hash
    assert rep["resolution_verification"]["verification_status"] == "VERIFIED_RESOLVED"
    assert "phases" in rep["response_rulebook"]
