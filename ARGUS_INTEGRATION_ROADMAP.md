# ARGUS DFIR Integration Roadmap

| Priority | Task | Description | Dependencies | Expected Outcome |
|---|---|---|---|---|
| **P0** | Recreate Python `.venv` & Test Baseline | Restore `.venv` with `requirements.txt` and run `pytest`. | None | All unit/integration tests executable. |
| **P0** | Incident & Evidence DB Schema (Phase A) | **COMPLETED (SQLite-verified; live MySQL pending):** Added `incidents`, `runbook_executions`, `runbook_step_executions`, `response_actions`, `approval_requests`, `soar_audit_events` to `database/schema.sql`. | MySQL | Persistent, restart-safe SOAR & provenance storage. |
| **P1** | Evidence Normalization Layer | Implement normalizer conforming to `ARGUS_EVIDENCE_SCHEMA.json` with SHA-256 hashing. | `evidence_collector.py` | Standardized, tamper-evident evidence records. |
| **P1** | Stage 4: RootGuard JSON Runbooks | **COMPLETED:** `backend/runbook_engine.py`, `backend/routes/runbook_routes.py`, `tests/test_runbook_engine.py` (12 passed). | `incident_investigator.py` | Deterministic/hybrid containment playbooks. |
| **P1** | Stage 5: Human Approval & Safe Containment | Build approval queue API/UI and controlled containment executor. | Runbook Engine | Human-gated endpoint isolation. |
| **P2** | Optional Chimera Adapter | Subprocess wrapper for `Invoke-WinArtifacts.ps1` (Registry/Amcache/Shimcache) with Admin check. | Normalization Layer | Deeper Windows forensic artifacts when available. |
| **P2** | Stage 7 & 8: Verification & Enriched Reports | Post-containment verification loop + full timeline/approval/verification in `report_generator.py`. | Stages 5–6 | Auditable closure & SOC-grade PDF/JSON reports. |
| **P3** | Optional Cerberus Volatility 3 Adapter | Wrap `Invoke-Vol3Analysis.ps1` for optional deep memory analysis. | Chimera/Memory dump | Advanced memory forensics for critical incidents. |
