# ARGUS — Comprehensive Project & Integration Audit

**Audit Type:** Read-Only Technical Audit  
**Date:** 2026-12-04  

---

## 1. Executive Summary
ARGUS is a **functional early-detection prototype + API-driven SOAR backend**, **not yet production-ready**.
- **Working & Live Verified:** Stage 1 (`Watchdog` → 30s `BehavioralWindow` → locked `RandomForestClassifier` → Socket.IO + Windows Toast) detected a live `.locked` burst (`ransomware_probability = 0.728`), and Flask serves all 53 routes.
- **Implemented & Mock/SQLite-Tested:** Stages 2–8 (`evidence_collector.py`, `triage_engine.py`, `rulebook_engine.py`, `incident_investigator.py`, `runbook_engine.py`, `response_manager.py`, `incident_manager.py`, `resolution_verifier.py`, `report_generator.py`) pass `50 passed, 1 skipped` across unit/E2E tests using mocks, `tmp_path`, `dry_run=True`, and in-memory SQLite.
- **Broken / Unverified:**
  1. **Confirmed Deadlock (`backend/monitor.py:319 -> 283`):** `update_settings()` calls `get_settings()` while holding non-reentrant `self.lock = Lock()` when rejecting `"C:\\Windows"`, causing `test_12_safety_prevent_monitoring_system_root` to hang indefinitely.
  2. **MySQL Live Verification Blocked:** Local MySQL `root@localhost` rejected `.env` credentials (`ERROR 1045`), so all live API runs fall back to `"durable": False` (`memory_fallback`).
  3. **Disconnected Frontend SOAR & Auto-Orchestration:** `frontend/src/services/*.ts` has zero calls to `/api/evidence/collect`, `/api/investigate`, `/api/runbooks/*`, `/api/responses/*`, or `/api/incidents/*`. Stage 1 auto-triggers Stage 2 (`monitor.py:_trigger_stage2_evidence_async`) but does **not** auto-create Stage 3–6 tickets.

---

## 2. Complete Repository Inventory
- **`backend/`**: `app.py` (Flask + Socket.IO factory), `monitor.py` (`SystemMonitorService`), `detection_service.py` (`QuickCheckManager`, `inspect_static_file`), `predict.py` (`PredictionService`), `database.py` (PyMySQL / `mysql-connector-python` + `get_db_cursor`), `evidence_collector.py`, `triage_engine.py`, `rulebook_engine.py`, `incident_investigator.py`, `runbook_engine.py`, `response_manager.py`, `incident_manager.py`, `resolution_verifier.py`, `report_generator.py`, `windows_notifications.py`, `demo_data.py`, `routes/{auth,demo,detection,evidence,investigation,monitor,prediction,report,runbook,soar}_routes.py`.
- **`ml_model/` (UNTOUCHED)**: `predict.py` (locked RF inference), `models/layer3_model.joblib`, `models/layer3_metadata.json`, `processed/layer3_prepared/preprocessing_pipeline.joblib`, `feature_extraction/feature_schema.py`, `monitoring/{behavioral_window,feature_storage,unified_telemetry}.py`, `risk_engine.py`, `alert_engine.py`.
- **`database/`**: `schema.sql` (10 tables: `users`, `monitoring_logs`, `predictions`, `reports`, `incidents`, `runbook_executions`, `runbook_step_executions`, `response_actions`, `approval_requests`, `soar_audit_events`).
- **`frontend/src/`**: `pages/{Home,Login,Dashboard,LiveMonitoring,Detection,MLEngine,History,Settings,NotFound}.tsx`, `components/DetectionModal.tsx`, `services/{api,authApi,detectionApi,monitoringApi,predictionApi,reportApi,socketService}.ts`.
- **`tests/` & `scripts/`**: 18 test files in `tests/` + `scripts/demo_all_4_threats_all_stages.py`.

---

## 3. Architecture Diagram

```mermaid
flowchart LR
    FS[Target Folder] -->|Watchdog| S1[Stage 1: monitor.py]
    S1 -->|30s Window + 6A/6B| ML[ml_model/predict.py]
    ML --> S1
    S1 -->|Async Cooldown| S2[Stage 2: evidence_collector.py]
    S1 -->|Socket.IO| FE[React Frontend]

    OP[API / Operator] --> S2
    S2 -->|Bundle + SHA-256| S3[Stage 3: incident_investigator.py]
    S3 -->|Verdict + Triage| S4[Stage 4: runbook_engine.py]
    S4 -->|AWAITING_APPROVAL| S5[Stage 5: response_manager.py]
    S5 -->|Approve/Reject/Dry-Run| S6[Stage 6: incident_manager.py]
    S6 --> S7[Stage 7: resolution_verifier.py]
    S7 --> S8[Stage 8: report_generator.py]
    S4 & S5 & S6 -->|get_db_cursor| DB[(MySQL / Memory Fallback)]
```

---

## 4. Eight-Stage Implementation Matrix

| Stage | Status | What Works | Gaps / Simulated Parts | Evidence |
|---|---|---|---|---|
| **1. Detection** | **LIVE VERIFIED** (with deadlock bug in `update_settings`) | Watchdog + 30s `BehavioralWindow` + locked RF (`0.728` prob on live burst) + `layer6a`/`layer6b` signals | `update_settings()` deadlocks on invalid system-root dir (`monitor.py:319->283`) | `backend/monitor.py:181,283,319,399-492` |
| **2. Evidence** | **TESTED / PARTIAL LIVE** | `psutil` processes (`children_by_ppid`), INET sockets, `wevtutil` Event Logs, SHA-256 hash | Non-Windows/unprivileged tests mocked; live `wevtutil` depends on Admin rights | `backend/evidence_collector.py:45-305`, `tests/test_evidence_collector.py` |
| **3. AI Investigation** | **TESTED / SIMULATED** | Context pruning, LLM JSON (`OPENAI_API_KEY`), deterministic heuristic fallback, 4-type triage | No live `OPENAI_API_KEY` verified; live demo hit `heuristic_fallback` | `backend/incident_investigator.py:45-290`, `backend/triage_engine.py` |
| **4. Runbook Engine** | **TESTED / SIMULATED** | Versioned catalog, deterministic selector, `AWAITING_APPROVAL` state, SQLite restart recovery | Live MySQL persistence unverified (`ERROR 1045`) | `backend/runbook_engine.py:25-300`, `tests/test_runbook_engine.py` |
| **5. Response & Approval** | **TESTED / SIMULATED** | Blocks execute (`403`) until `APPROVED`, duplicate/concurrent guards, `dry_run` `planned_command` | Real OS containment adapter not executed (`dry_run=True` only) | `backend/response_manager.py:25-240`, `tests/test_stages_5_to_8_live_verification.py` |
| **6. Incident Tickets** | **PARTIAL / SIMULATED** | `INC-*` idempotent merge, `durable`/`persistence_backend` flags, `HTTP 503` in strict mode | Live MySQL `ERROR 1045` -> `durable: False`; no FK to `predictions` | `backend/incident_manager.py:44-155`, `tests/test_phase_a_persistence.py` |
| **7. Resolution Verification** | **TESTED / SIMULATED** | Distinguishes `VERIFIED_RESOLVED` vs `VERIFICATION_FAILED` on residual PIDs/FS events | Relies on caller-supplied POST payload; does not auto-poll `psutil` | `backend/resolution_verifier.py:19-55` |
| **8. Reporting** | **PARTIAL / DISCONNECTED** | `generate_post_incident_report()` JSON preserves Stage 2 SHA-256 + triage + rulebook | Split from legacy PDF `report_routes.py` (which reads `predictions`/`reports`, not `incidents`) | `backend/report_generator.py:511-545`, `backend/routes/report_routes.py` |

---

## 5. Complete Component Connection Matrix
- **Frontend -> Flask API (`frontend/src/services/*.ts`):** **CONNECTED** for Auth, Monitoring, Predictions, Detection, Reports. **DISCONNECTED** for Stages 2–8 SOAR routes.
- **Stage 1 -> Stage 2 (`monitor.py:_trigger_stage2_evidence_async`):** **CONNECTED** (async daemon thread, 30s cooldown, **TESTED** with mocks).
- **Stage 2 -> Stage 3 (`investigation_routes.py:29-40`):** **CONNECTED** (auto-calls `evidence_collector` + `monitor_service.get_events()` if `evidence_bundle` omitted).
- **Stage 5 <-> Stage 4 & Stage 6 (`soar_routes.py:_sync_action_to_incident`):** **CONNECTED** (syncs approvals/executions to `incident_manager` & `runbook_engine.sync_approval_step`, **TESTED**).
- **Backend -> MySQL (`backend/database.py:get_db_cursor`):** **PARTIAL** (transactional PyMySQL wrapper exists, **UNVERIFIED** live due to `ERROR 1045`; verified via SQLite adapter in `tests/test_phase_a_persistence.py`).
- **Backend -> Socket.IO (`backend/socket_events.py`):** **CONNECTED** (`broadcast_prediction_event`, `broadcast_threat_alert`, `stage2_evidence_collected`).

---

## 6. API Endpoint Inventory (53 Registered Routes)
- **Core / Demo:** `GET /api/health` (`get_demo_health()`), `POST /api/predict`, `GET/POST /api/settings`, `POST /api/directory`, `GET/POST /api/browse-directory`, `GET/POST /api/notifications/test`, `/api/demo/{start,run,reset,stop,status}`.
- **Auth (`auth_routes.py`):** `POST /api/auth/{register,login,logout}`, `GET /api/auth/me`.
- **Stage 1 (`monitor_routes.py`, `prediction_routes.py`, `detection_routes.py`):** `/api/monitoring/*`, `/api/predictions/*`, `/api/detection/{folder/start,folder/<id>,file}`.
- **Stage 2 (`evidence_routes.py`):** `GET/POST /api/evidence/collect`.
- **Stage 3 (`investigation_routes.py`):** `POST /api/investigate`.
- **Stage 4 (`runbook_routes.py`):** `POST /api/runbooks/select`, `POST /api/runbooks/<id>/execute`, `GET /api/runbooks/<id>`.
- **Stage 5–8 (`soar_routes.py`, `report_routes.py`):** `POST /api/responses/{recommend,<id>/approve,<id>/reject,<id>/execute}`, `GET/POST /api/incidents`, `GET /api/incidents/<id>`, `POST /api/incidents/<id>/verify`, `GET /api/incidents/<id>/report`, `GET /api/reports`, `GET /api/reports/<id>`, `GET /api/reports/<id>/pdf`.

---

## 7. Frontend / Backend Integration Matrix
- **Consumed by Frontend:** Auth, Monitoring start/stop/settings, Predictions latest/history/metadata, Folder Check (`DetectionModal.tsx` renders Stage 2 Triage + Stage 3 Rulebook), Dashboard (`Dashboard.tsx` Threat Classification panel), History (`History.tsx` badge), Legacy Reports/PDF.
- **Backend APIs NOT Consumed by Frontend:** `/api/evidence/collect`, `/api/investigate`, `/api/runbooks/*`, `/api/responses/*`, `/api/incidents/*`.

---

## 8. Database & Persistence Matrix
- **MySQL (`database/schema.sql`, `backend/database.py`):** `users`, `monitoring_logs`, `predictions`, `reports`, `incidents`, `runbook_executions`, `runbook_step_executions`, `response_actions`, `approval_requests`, `soar_audit_events`.
- **Durability:** `IncidentManager`, `RunbookEngine`, and `ResponseManager` support `strict_persistence` / `ARGUS_REQUIRE_DB=1` (returning HTTP `503` on outage), but default to `memory_fallback` (`durable: False`) when MySQL is unreachable.
- **Schema Gap:** `incidents` has no foreign key to `predictions(id)` or `alerts`. The `alerts` table is referenced in `monitor.py:562` and `detection_service.py:293` but is **missing from `database/schema.sql`**.

---

## 9. ML Integration Report (`ml_model/` Untouched)
- **Model:** Locked `RandomForestClassifier` (`scikit-learn==1.6.1`, `n_estimators=500`, `class_weight='balanced'`, threshold `0.69`, `ml_model/models/layer3_model.joblib`).
- **Features:** Exact 33 features (`ml_model/feature_extraction/feature_schema.py:31-87`: 23 filesystem + 10 process/system).
- **Controlled Benchmark vs Live:** `98.45%` accuracy on `129` synthetic test samples (`359` total; `train_layer3.py:19-22` warns of baseline zero-variance rename features). Live monitoring (`monitor.py`) invokes `UnifiedTelemetry` with `layer6a` and `layer6b` populated.

---

## 10. Security & Reliability Findings
1. **Critical Deadlock (`backend/monitor.py:181,283,304,319`):** `update_settings()` holds non-reentrant `self.lock = Lock()` and calls `self.get_settings()` (which also acquires `self.lock`) on invalid directory rejection (`"C:\\Windows"`), permanently deadlocking the thread.
2. **Permissive CORS (`backend/app.py:26`):** `CORS(app, resources={r"/*": {"origins": "*"}})` despite `# Specific CORS origins for local dev (no wildcard)`.
3. **Debug Mode (`backend/app.py:124`):** `debug=True` enabled in `__main__`.
4. **Evidence Integrity:** SHA-256 detects tampering, but without a signed manifest/WORM store it is not cryptographically immutable.
5. **Approval & Command Guardrails:** Stage 5 strictly enforces `APPROVED` state (`403` otherwise) and `dry_run=True` default; no arbitrary shell execution.

---

## 11. Test Execution & Coverage Report
- **Stage 1–8 Targeted Suites (`11` test files):** **50 passed, 1 skipped** (`3.93s`).
- **CRUD Regression (`tests/test_crud_regressions.py`):** **1 passed** (`8.51s`) after `tmp_path` fix.
- **Full `python -m pytest -v` Discovery:** **5 collection errors** (4 binary `.txt` files in `ml_model/monitoring/test_folder/` due to missing `pytest.ini` `testpaths = tests`; 1 import-time `Observer.start()` failure on hardcoded `C:\Users\aharnish\...` in `tests/test_micro_probe.py:15,62`).
- **Isolated `test_12_safety_prevent_monitoring_system_root`:** **TIMED OUT** due to the `self.lock` deadlock above.

---

## 12–14. Disconnected, Duplicate & Critical Bugs
- **Disconnected:** Frontend UI <-> Stages 2–8 SOAR APIs; Legacy PDF `report_routes.py` <-> Stage 6 `incidents`.
- **Duplicate/Obsolete:** `test_stages_4_to_7_pending_implementation` (skipped placeholder in `test_argus_pipeline_e2e.py`).
- **Critical Bugs:** (1) `monitor.py:319->283` `self.lock` deadlock; (2) Missing `alerts` table DDL in `database/schema.sql`; (3) Missing `pytest.ini` causing `ml_model/` binary file collection; (4) `tests/test_micro_probe.py` hardcoded author path + import-time observer.

---

## 15–16. Production-Readiness Assessment & Remediation Roadmap
- **P0:** Fix `monitor.py:319` deadlock (release `self.lock` before `self.get_settings()`).
- **P0:** Set MySQL `root` password to match `.env`, add `alerts` DDL to `database/schema.sql`, and run live `ARGUS_REQUIRE_DB=1` smoke test.
- **P0:** Add `pytest.ini` (`testpaths = tests`, `python_files = test_*.py`) and fix/quarantine `tests/test_micro_probe.py`.
- **P1:** Unify Stage 8 PDF export (`report_routes.py`) to read Stage 6 `incidents`.
- **P2:** Wire Stage 2–8 SOAR endpoints into the React frontend.

---

## Final Verdict
- **Genuinely Working Today:** Stage 1 live Watchdog + locked RF detection + Socket.IO + Windows Toast + Flask API routing + Stage 4–8 backend state machines (in-memory/SQLite).
- **Implemented but Not Connected:** Frontend UI for Stages 2–8 SOAR; Stage 1 -> Stage 3–6 auto-ticket creation; Stage 6 `incidents` -> PDF export.
- **Connected but Not Verified:** Live MySQL persistence (`ERROR 1045`), live `OPENAI_API_KEY` LLM calls, live privileged `wevtutil` Security/Sysmon queries.
- **Simulated:** Stage 5 containment (`dry_run=True`), Stage 7 verification inputs, SQLite-backed Phase A restart tests.
- **Broken:** `update_settings()` deadlock on invalid directory (`monitor.py:319->283`); default `pytest` discovery; `tests/test_micro_probe.py`.
- **Must Fix Before Real Deployment:** (1) `monitor.py` deadlock, (2) live MySQL auth + `alerts` DDL, (3) `pytest.ini` + `test_micro_probe.py`, (4) disable `debug=True` & wildcard CORS, (5) unify PDF reporting and wire frontend SOAR controls.
