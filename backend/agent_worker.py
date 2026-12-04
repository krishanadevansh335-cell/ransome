"""
Standalone 24/7 Agentic SOC Worker for Laptop B (Supabase-backed).

Atomically claims NEW/OPEN/INVESTIGATION_REQUIRED incidents via Supabase RPC,
runs deterministic Stage 3 -> Stage 4 -> Stage 5 approval request, and logs
structured agent_activity + versioned investigation_runs.
"""

from __future__ import annotations

import logging
import os
import socket
import time
from typing import Any, Dict, Optional

try:
    from backend.incident_investigator import investigate_incident
    from backend.response_manager import response_manager
    from backend.runbook_engine import runbook_engine
    from backend.supabase_store import SupabaseStore
except ImportError:
    from incident_investigator import investigate_incident
    from response_manager import response_manager
    from runbook_engine import runbook_engine
    from supabase_store import SupabaseStore

logger = logging.getLogger(__name__)
supabase_store = SupabaseStore()


def process_one_ticket(worker_id: str) -> Optional[Dict[str, Any]]:
    ticket = supabase_store.claim_next_incident(worker_id=worker_id)
    if not ticket:
        return None

    inc_id = ticket["incident_id"]
    ev_ver = int(ticket.get("evidence_version", 1))
    t0 = time.monotonic()

    try:
        evidence_bundle = ticket.get("evidence_ref") or {}
        inv = investigate_incident(evidence_bundle)
        dur_ms = int((time.monotonic() - t0) * 1000)

        run = supabase_store.record_investigation_run(inc_id, ev_ver, inv, duration_ms=dur_ms)
        supabase_store.record_agent_activity(
            incident_id=inc_id,
            agent_name="incident_investigator",
            tool_name="rulebook_v1",
            operation="evaluate_correlation_rules",
            status="COMPLETED",
            reason=f"Evaluated evidence version {ev_ver}",
            output_refs=[run["run_id"]],
        )

        ticket["investigation_summary"] = inv
        ticket["ransomware_type"] = inv.get("ransomware_type") or ticket.get("ransomware_type")

        if str(inv.get("verdict") or "").lower() == "false_positive":
            ticket["status"] = "CLOSED"
            return supabase_store.upsert_incident(ticket)

        runbook = runbook_engine.select_runbook(inv)
        ticket["runbook_execution"] = runbook
        ticket["runbook_version"] = int(ticket.get("runbook_version", 0)) + 1
        supabase_store.record_agent_activity(
            incident_id=inc_id,
            agent_name="runbook_engine",
            tool_name="select_runbook",
            operation="prepare_containment_plan",
            status="COMPLETED",
            reason=f"Selected runbook {runbook.get('runbook_id', 'default')}",
        )

        actions = runbook.get("recommended_actions") or [
            {"action_type": "quarantine_file", "target": evidence_bundle.get("monitored_path", "endpoint")}
        ]
        for act in actions:
            response_manager.recommend_action(
                incident_id=inc_id,
                action_type=act.get("action_type", "quarantine_file"),
                target=act.get("target", "endpoint"),
                reason=f"Stage 4 runbook {runbook.get('runbook_id', 'default')} (evidence v{ev_ver})",
                dry_run=True,
            )

        ticket["status"] = "AWAITING_APPROVAL"
        return supabase_store.upsert_incident(ticket)
    except Exception as exc:
        logger.exception("Worker failed processing %s: %s", inc_id, exc)
        supabase_store.record_agent_activity(
            incident_id=inc_id,
            agent_name="agent_worker",
            tool_name="process_one_ticket",
            operation="stage_3_to_5",
            status="FAILED",
            error=str(exc),
        )
        ticket["status"] = "NEEDS_REVIEW"
        return supabase_store.upsert_incident(ticket)


def run_forever(poll_interval: float = 2.0) -> None:
    worker_id = f"{socket.gethostname()}-worker-{os.getpid()}"
    logger.info("ARGUS 24/7 Supabase Worker started: %s", worker_id)
    while True:
        try:
            if not process_one_ticket(worker_id):
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            break
        except Exception as exc:
            logger.exception("Worker loop error: %s", exc)
            time.sleep(poll_interval)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run_forever()
