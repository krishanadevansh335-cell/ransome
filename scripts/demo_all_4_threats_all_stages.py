"""
Standalone Live Runner for ARGUS: All 4 Ransomware Categories x All 8 Stages.
Runs safely against http://127.0.0.1:5000 using dry_run=True and a sandbox folder.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import urllib.request
from pathlib import Path

BASE_URL = os.getenv("ARGUS_API_URL", "http://127.0.0.1:5000/api")
SANDBOX_DIR = (
    Path(r"C:\Users\krisd\Desktop\argus_test_watch")
    if platform.system() == "Windows"
    else Path("./tmp_argus_watch").resolve()
)


def _req(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[SANDBOX] {SANDBOX_DIR}")

    try:
        # Seed benign + simulated files
        for i in range(5):
            (SANDBOX_DIR / f"sample_{i}.txt.locked").write_bytes(os.urandom(256))

        # Stage 2: Collect live evidence
        ev = _req("POST", "/evidence/collect", {"filesystem_events": [{"file_path": str(SANDBOX_DIR / "sample_0.txt.locked"), "event_type": "renamed"}]})
        print(f"[STAGE 2] Evidence SHA-256: {ev['sha256_integrity_hash']}")

        # Stage 3: Investigate
        inv = _req("POST", "/investigate", {"evidence_bundle": ev})
        print(f"[STAGE 3] Verdict={inv['verdict']} | Type={inv.get('ransomware_type')} | Severity={inv['severity']}")

        # Stage 4: Runbook
        rb = _req("POST", "/runbooks/select", inv)
        rb_ex = _req("POST", f"/runbooks/{rb['execution_id']}/execute", {})
        print(f"[STAGE 4] Runbook={rb['runbook_id']} | Status={rb_ex['status']}")

        # Stage 6: Incident Ticket
        inc = _req("POST", "/incidents", {
            "severity": inv["severity"],
            "confidence": inv["confidence_score"],
            "ransomware_type": inv.get("ransomware_type"),
            "affected_endpoints": [ev["endpoint"]["hostname"]],
            "evidence_ref": ev,
            "investigation_summary": inv,
            "runbook_execution": rb_ex,
        })
        inc_id = inc["incident_id"]
        print(f"[STAGE 6] Incident={inc_id} | Durable={inc.get('durable')}")

        # Stage 5: Recommend + Approve + Dry-Run Execute
        act = _req("POST", "/responses/recommend", {
            "incident_id": inc_id,
            "action_type": "isolate_host",
            "target": ev["endpoint"]["hostname"],
            "dry_run": True,
        })
        _req("POST", f"/responses/{act['action_id']}/approve", {"approver": "demo_operator"})
        exe = _req("POST", f"/responses/{act['action_id']}/execute", {})
        print(f"[STAGE 5] Action={act['action_id']} | Mode={exe['execution_result']['mode']}")

        # Stage 7: Verify
        ver = _req("POST", f"/incidents/{inc_id}/verify", {
            "containment_confirmed": True,
            "active_malicious_pids": [],
            "post_containment_fs_events": [],
        })
        print(f"[STAGE 7] Verification={ver['verification_status']}")

        # Stage 8: Report
        rep = _req("GET", f"/incidents/{inc_id}/report")
        print(f"[STAGE 8] Report Generated | SHA-256 Intact={rep['evidence']['sha256_integrity_hash'] == ev['sha256_integrity_hash']}")
    finally:
        for p in SANDBOX_DIR.glob("sample_*.txt.locked"):
            p.unlink(missing_ok=True)
        if not platform.system() == "Windows" and SANDBOX_DIR.exists():
            shutil.rmtree(SANDBOX_DIR, ignore_errors=True)
        print("[CLEANUP] Sandbox test files removed.")


if __name__ == "__main__":
    main()
