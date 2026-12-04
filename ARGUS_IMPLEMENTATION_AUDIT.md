# ARGUS – Complete Implementation Audit & Remaining Development Roadmap

**Audit Date:** 2026-12-04  
**Scope:** Assessment-only audit of the existing repository (`RansomGuard AI` / `ARGUS` codebase) against the 8-stage target ransomware detection, investigation, response, and reporting workflow.

---

## A. Executive Summary

### Current Project Maturity
The repository is a **functional early-detection prototype (RansomGuard AI)** rather than the full 8-stage autonomous SOC/SOAR platform envisioned for **ARGUS**.  
- **Stages 1 (Detection)** and **8 (PDF/JSON Report Generation)** have real, connected backend implementations backed by a locked RandomForest ML model (`ml_model/predict.py`), Watchdog filesystem monitoring (`backend/monitor.py`), MySQL persistence (`database/schema.sql`), Socket.IO real-time streaming (`backend/socket_events.py`), and a React/Vite frontend (`frontend/src/`).
- **Stages 2–7** (multi-source evidence collection, AI-powered incident investigation, runbook selection/execution, human-approved endpoint isolation, persistent incident ticketing, and post-containment resolution verification) are **NOT IMPLEMENTED** in the backend, database, or frontend.

### What ARGUS Can Genuinely Do Today
1. **Monitor a target directory** in real time via `watchdog` (`backend/monitor.py`) using a 30-second `BehavioralWindow` (`ml_model/monitoring/behavioral_window.py`) and extract 33 canonical Layer-2 features.
2. **Run ML inference** via the locked Layer-3 `RandomForestClassifier` (`ml_model/predict.py`, threshold `0.69`) and compute risk/alert decisions.
3. **Run on-demand folder behavioral checks and static single-file inspection** (`backend/detection_service.py`, `/api/detection/folder/start`, `/api/detection/file`).
4. **Stream live events and alerts** over Socket.IO (`backend/socket_events.py`) and send Windows 10/11 Toast notifications (`backend/windows_notifications.py`).
5. **Persist monitoring logs, predictions, users, and reports** in MySQL (`database/schema.sql`) and **export PDF/JSON reports** via ReportLab (`backend/report_generator.py`, `/api/reports/<report_id>/pdf`).
6. **Authenticate users** with JWT/PBKDF2 (`backend/routes/auth_routes.py`).

### What Is Still Simulated / Missing
- **Multi-source telemetry (Stage 2):** No Windows Event Log, network connection, or parent-child process tree correlation exists.
- **AI Investigation (Stage 3):** No LLM/AI agent integration, no hypothesis vs. fact separation, no automated root-cause or timeline synthesis.
- **Runbooks (Stage 4):** No runbook definitions, selection engine, or execution state machine.
- **Response & Isolation (Stage 5):** No host/network isolation mechanism, no human-in-the-loop approval workflow.
- **Incident Ticketing (Stage 6):** No `incidents` or `tickets` table/API; only `predictions` and `reports` exist.
- **Resolution Verification (Stage 7):** No post-containment verification loop or auditable resolution state.
- **Demo Mode:** `backend/demo_data.py` and `backend/routes/demo_routes.py` provide simulated demo data (`demo: true`, `source: "demo"`), and `GET /api/health` currently returns `get_demo_health()`.

### Biggest Technical Limitations
1. **No SOAR/Response or AI Agent Layer:** The codebase stops at detection, alerting, and static PDF reporting.
2. **Filesystem-Only Telemetry:** Detection relies on `watchdog` + `psutil` process/file features, lacking Windows Event Logs (Sysmon/Security) and network telemetry.
3. **Environment/Test Runner Drift:** `.venv\Scripts\python.exe` points to a missing `C:\Python312\python.exe`, and system Python 3.13 lacks `pytest`, preventing automated backend test execution in the current environment without recreating the virtualenv.

---

## B. Feature-by-Feature Status

| Stage | Feature | Status | Existing Implementation | Missing Work | Evidence |
|---|---|---|---|---|---|
| **Stage 1** | Ransomware Activity Detection | **COMPLETE** (for filesystem/ML scope) | Watchdog monitor, 30s `BehavioralWindow`, 33-feature extractor, locked `RandomForestClassifier` (threshold `0.69`), risk/alert engine, MySQL + Socket.IO persistence. | Multi-endpoint agent deployment; non-filesystem signals. | `backend/monitor.py`, `backend/predict.py`, `ml_model/predict.py`, `ml_model/monitoring/behavioral_window.py` |
| **Stage 2** | Additional Evidence Collection | **PARTIALLY COMPLETE** | Filesystem events (`watchdog`) and basic process features (`psutil` in `ml_model/feature_extraction/process_features.py`). | Windows Event Logs (Sysmon/4688), network connections/sockets, full parent-child PID tree correlation, endpoint inventory. | `ml_model/feature_extraction/process_features.py`, `ml_model/monitoring/unified_telemetry.py` |
| **Stage 3** | AI-Powered Incident Investigation | **NOT IMPLEMENTED** | Rule-based behavioral summary text in `generate_behavioral_summary()`. | LLM/AI agent pipeline, cross-source event correlation, confirmed facts vs. hypotheses separation, AI confidence scoring. | `backend/report_generator.py` (`generate_behavioral_summary`) |
| **Stage 4** | Runbook Selection | **NOT IMPLEMENTED** | None. | Runbook schema/library, rule/AI/hybrid selector, step state tracking, retry/failure handling. | Absent from `backend/routes/` and `database/schema.sql` |
| **Stage 5** | Response Initiation & Human Approval | **NOT IMPLEMENTED** | Only `recommended_action` string in alert/report payloads and Windows Toast notifications. | Containment/isolation executor, human approval queue/UI, approval audit log, rollback/failure handling. | `backend/windows_notifications.py`, `backend/report_generator.py` |
| **Stage 6** | Incident Ticket Generation | **NOT IMPLEMENTED** | `predictions` and `reports` tables in MySQL; no incident ticket entity. | `incidents` / `tickets` DB schema, lifecycle state machine, ticket CRUD API, frontend ticket view. | `database/schema.sql` |
| **Stage 7** | Resolution Verification | **NOT IMPLEMENTED** | None. | Post-containment endpoint status check, post-isolation activity monitoring, verified resolution gate. | Absent from `backend/` and `frontend/src/pages/` |
| **Stage 8** | Post-Incident Report Generation | **PARTIALLY COMPLETE** | ReportLab PDF & JSON generation from `predictions`/`monitoring_logs`, persisted in `reports` table, downloadable via `/api/reports/<id>/pdf`. | Attack timeline, root cause analysis, AI investigation findings, human approval history, containment results, resolution verification. | `backend/report_generator.py`, `backend/routes/report_routes.py`, `database/schema.sql` |

---

## C. Architecture Overview

### Current Stack
- **Frontend:** React 19, TypeScript, Vite 7, Tailwind CSS, Radix UI, Recharts, `wouter`, `axios`, `socket.io-client` (`frontend/package.json`).
- **Backend:** Python, Flask 3, Flask-CORS, Flask-SocketIO (`backend/app.py`).
- **ML & Telemetry:** `scikit-learn==1.6.1`, `joblib`, `pandas`, `numpy`, `watchdog`, `psutil` (`requirements.txt`, `ml_model/`).
- **Database:** MySQL (`pymysql` / `mysql-connector-python`, `database/schema.sql`).
- **Reporting & Notifications:** `reportlab` (`backend/report_generator.py`), `winotify` (`backend/windows_notifications.py`).

### Current Data Flow
```mermaid
flowchart LR
    FS[Target Directory] -->|watchdog events| MON[backend/monitor.py]
    MON -->|30s window| BW[BehavioralWindow 33 features]
    BW -->|predict| ML[ml_model/predict.py RandomForest]
    ML -->|prediction + risk| DB[(MySQL: monitoring_logs, predictions, reports)]
    MON -->|live stream| WS[Flask-SocketIO]
    WS -->|socket.io-client| FE[React Frontend]
    FE -->|REST /api/*| API[Flask Blueprints]
    API --> DB
    API -->|PDF/JSON| REP[backend/report_generator.py]
```

---

## D. Existing Functionality

- **Backend Entry & Blueprints (`backend/app.py`):**
  - `/api/health` (returns `get_demo_health()`), `/api/predict`, `/api/settings`, `/api/directory`, `/api/browse-directory`, `/api/notifications/test`.
  - Blueprints: `/api/monitoring` (`monitor_routes.py`), `/api/predictions` (`prediction_routes.py`), `/api/reports` (`report_routes.py`), `/api/auth` (`auth_routes.py`), `/api/demo` (`demo_routes.py`), `/api/detection` (`detection_routes.py`).
- **Live Monitoring & Detection (`backend/monitor.py`, `backend/detection_service.py`):**
  - `MonitorService` watches a configured directory, aggregates 30s behavioral windows, runs `PredictionService.predict()`, persists to MySQL, and emits Socket.IO events.
  - `detection_service.py` supports isolated folder behavioral checks (`/api/detection/folder/start`) and static file inspection (`/api/detection/file`).
- **ML Inference (`ml_model/predict.py`, `backend/predict.py`):**
  - Loads locked `layer3_model.joblib` (`RandomForestClassifier`, threshold `0.69`) and `preprocessing_pipeline.joblib` once at import.
- **Database (`database/schema.sql`):**
  - Tables: `users`, `monitoring_logs`, `predictions`, `reports`.
- **Frontend (`frontend/src/`):**
  - Pages: `Home.tsx`, `Login.tsx`, `Dashboard.tsx`, `LiveMonitoring.tsx`, `Detection.tsx`, `MLEngine.tsx`, `History.tsx`, `Settings.tsx`, `NotFound.tsx`.
  - Services: `api.ts`, `authApi.ts`, `monitoringApi.ts`, `predictionApi.ts`, `reportApi.ts`, `detectionApi.ts`, `socketService.ts`.

---

## E. Missing Functionality

1. **Multi-Source Evidence Collector (Stage 2):** Windows Event Log (Sysmon/Security) ingestion, active network connection/socket capture, parent-child process lineage, and unified incident evidence bundle.
2. **AI Investigation Engine (Stage 3):** LLM/agentic orchestrator that ingests the evidence bundle, correlates cross-source events, separates confirmed facts from hypotheses, and outputs structured findings + confidence.
3. **Runbook Engine (Stage 4):** Declarative runbook definitions (JSON/YAML), rule/AI hybrid selector, step-by-step execution tracker, and retry/failure handling.
4. **Response & Human Approval Workflow (Stage 5):** Safe containment actions (e.g., host network isolation, process suspension/quarantine), explicit human approval API + UI modal/queue, and execution audit trail.
5. **Incident Ticket System (Stage 6):** Persistent `incidents` table and lifecycle (`OPEN` → `INVESTIGATING` → `AWAITING_APPROVAL` → `CONTAINED` → `VERIFIED_RESOLVED` → `CLOSED`).
6. **Resolution Verification Service (Stage 7):** Automated post-containment checks verifying isolation state and absence of new malicious activity before allowing `RESOLVED` status.
7. **Full Post-Incident Report Enrichment (Stage 8):** Extending `report_generator.py` to pull timeline, root cause, AI findings, approval history, containment results, and verification proof from the incident record.

---

## F. Integration Gaps

- **Health Endpoint Uses Demo Data:** `backend/app.py` line 31 routes `GET /api/health` to `get_demo_health()`, returning `demo: true` even when live monitoring is active.
- **No Incident/Ticket Link Between Detection and Reports:** `reports` links to `prediction_id`, not an `incident_id`, so multi-event attacks cannot be grouped into a single incident lifecycle.
- **Frontend Lacks SOAR/Incident Views:** `frontend/src/pages/` has monitoring, detection, ML engine, and history views, but no incident triage, AI investigation, runbook, or approval queue UI.

---

## G. Bugs and Technical Debt

- **Broken Python Virtualenv:** `.venv\Scripts\python.exe` fails with `No Python at '"C:\Python312\python.exe'`, and system Python 3.13 does not have `pytest` installed. Backend tests (`tests/`) could not be executed in this environment.
- **Permissive CORS:** `backend/app.py` line 26 configures `CORS(app, resources={r"/*": {"origins": "*"}})` despite a comment stating `# Specific CORS origins for local dev (no wildcard)`.
- **No Automated Tests for Stages 2–7:** Existing `tests/` cover auth, CRUD, monitoring, prediction, reporting/PDF, and Windows notifications, but none exist for investigation, runbooks, response, or verification.

---

## H. Remaining Development Roadmap

| Priority | Task | Description | Dependencies | Expected Outcome |
|---|---|---|---|---|
| **P0** | Fix Python Environment & Run Test Suite | Recreate `.venv` with Python 3.12/3.13, install `requirements.txt`, run `pytest tests/`. | None | Verified baseline test pass/fail status. |
| **P0** | Design & Migrate `incidents` Schema | Add `incidents`, `incident_evidence`, `runbook_executions`, `approval_requests` tables to `database/schema.sql`. | MySQL | Persistent incident lifecycle storage. |
| **P1** | Stage 2: Evidence Collector | Collect process tree (`psutil`), network connections (`psutil.net_connections`), and Windows Event Logs. | `incidents` schema | Correlated multi-source evidence bundle per incident. |
| **P1** | Stage 3: AI Investigation Agent | Implement LLM/agentic analyzer with fact-vs-hypothesis separation and structured JSON output. | Evidence Collector | Automated investigation summary & confidence score. |
| **P1** | Stage 4: Runbook Engine | Define ransomware runbooks, hybrid selector, and step state tracker. | AI Investigation | Deterministic, auditable response playbooks. |
| **P1** | Stage 5: Response & Human Approval | Build approval queue API/UI and safe containment adapter (dry-run/sandboxed + real). | Runbook Engine | Human-approved containment execution. |
| **P2** | Stage 6 & 7: Ticket Lifecycle & Verification | Wire ticket creation at detection, and post-containment verification before `RESOLVED`. | Response Execution | Auditable end-to-end incident closure. |
| **P2** | Stage 8: Enrich Post-Incident Reports | Update `report_generator.py` to include timeline, AI findings, approvals, and verification. | Stages 3–7 | Complete SOC-grade exportable PDF/JSON reports. |
| **P3** | Frontend SOAR Console | Add Incident Triage, Investigation, Runbook, and Approval UI pages. | Backend APIs | Full end-to-end operator workflow in browser. |

---

## I. End-to-End Acceptance Criteria

1. **Detection:** Simulated/test ransomware file activity in monitored folder triggers Layer-3 prediction (`RANSOMWARE`, prob ≥ 0.69) and creates an `OPEN` incident.
2. **Evidence Collection:** Incident automatically attaches filesystem events, process tree (PID/PPID), network connections, and relevant Windows Event Log entries.
3. **AI Investigation:** AI agent produces a summary distinguishing confirmed telemetry facts from hypotheses, listing affected files/processes/endpoints and confidence.
4. **Runbook Selection:** System selects a matching containment runbook and tracks each step's state (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`).
5. **Human Approval & Response:** System recommends isolation with rationale, blocks execution until explicit human approval, records decision, and executes/tracks containment.
6. **Ticket Generation:** Persistent incident ticket exists from detection through closure with all linked artifacts.
7. **Resolution Verification:** System re-checks endpoint/activity post-containment; incident cannot be marked `RESOLVED` until verification passes.
8. **Post-Incident Report:** Exportable PDF/JSON report contains all 12 required sections sourced from the persisted incident record.

---

## K. Verified Test Results & Stages 4–7 Technical Implementation Plan

### Verified Test Results (`.venv` Python 3.13.15, `pytest 9.2.0`)
- **Stage 1–3 & 8 E2E + Unit Suites (`tests/test_argus_pipeline_e2e.py`, `tests/test_evidence_collector.py`, `tests/test_incident_investigator.py`):** **10 passed, 1 skipped** (`test_stages_4_to_7_pending_implementation` skipped).
- **Pre-existing Collection Error:** `tests/test_micro_probe.py` fails during collection (`FileNotFoundError: [WinError 3]` / `_queue.Empty` in `watchdog` `raw_obs.start()` at module import time).
- **Note:** Stage 2 E2E tests use mocked `psutil` / Event Log telemetry; real Windows endpoint collection requires live integration testing on a Windows host.

### Technical Implementation Plan for Missing Stages 4–7
1. **Stage 6 (Persistent Incident Ticket Schema — P0):** Add `incidents`, `incident_evidence`, `runbook_executions`, and `approval_requests` tables to `database/schema.sql`, reusing `backend/database.py`.
2. **Stage 4 (Runbook Engine — P1):** Create `backend/runbook_engine.py` with RootGuard-derived JSON runbooks, hybrid rule/AI selector, step state tracking (`PENDING` → `RUNNING` → `COMPLETED`/`FAILED`), and unit tests.
3. **Stage 5 (Human Approval & Safe Response — P1):** Create `backend/response_manager.py` and `/api/responses/*` routes; block all containment actions until explicit human approval is recorded, with a dry-run/safe executor.
4. **Stage 7 (Resolution Verification — P2):** Create `backend/resolution_verifier.py` to re-check endpoint isolation and post-containment file/process activity before allowing `RESOLVED` status.


1. **What percentage of the intended system is genuinely implemented?**  
   **~25–30%** of the full 8-stage ARGUS vision (Stage 1 detection and Stage 8 basic PDF reporting + auth/UI shell are implemented; Stages 2–7 are largely absent).
2. **Which stages are fully functional?**  
   **Stage 1** (filesystem-based ransomware detection + ML inference) is functional. **Stage 8** (PDF/JSON report generation) is partially functional for detection-level data.
3. **Which stages are only UI or mock implementations?**  
   None of Stages 3–7 even have dedicated UI/mock implementations yet; they are **NOT IMPLEMENTED**. (`backend/demo_data.py` only mocks monitoring/prediction/report data for demo mode.)
4. **What is the biggest blocker to completing ARGUS?**  
   The absence of the **incident lifecycle & SOAR orchestration layer** (Stages 2–7: evidence correlation, AI investigation, runbook engine, human approval, and containment/verification).
5. **What are the next five tasks we should implement?**  
   (1) Fix `.venv` and run `pytest` baseline; (2) Add `incidents` & SOAR tables to `database/schema.sql`; (3) Build Stage 2 multi-source evidence collector; (4) Build Stage 3 AI investigation agent; (5) Build Stage 4–5 runbook + human approval workflow.
6. **What can be demonstrated reliably right now?**  
   Real-time folder monitoring, ML-based ransomware detection, live Socket.IO dashboard updates, Windows Toast notifications, and PDF/JSON detection report export.
7. **What cannot honestly be demonstrated yet?**  
   Multi-source (network/Event Log) correlation, AI-powered incident investigation, runbook execution, human-approved endpoint isolation, incident ticketing, and post-containment resolution verification.
8. **What is required for a complete end-to-end demonstration?**  
   Implementing Stages 2–7 (database schema, evidence collector, AI agent, runbook engine, approval-gated response, verification loop) and wiring them into the existing React frontend and `report_generator.py`.

## L. Phase A – Persistent SOAR State Results

- **Implemented (`database/schema.sql`, `backend/runbook_engine.py`, `backend/response_manager.py`, `backend/routes/runbook_routes.py`, `backend/routes/soar_routes.py`):**
  - Added `runbook_executions`, `runbook_step_executions`, `response_actions`, `approval_requests`, and `soar_audit_events` tables with unique constraints (`uq_exec_step`, `uq_incident_action_target`, `uq_approval_action`) and foreign keys.
  - Added transactional DB persistence via `get_db_cursor()`, restart recovery (`get_execution()`, `get_action()`, `list_pending_approvals()`), duplicate action prevention, concurrent approval/execution locking, and explicit `ConnectionError`/HTTP `503` when `ARGUS_REQUIRE_DB=1` (`strict_db=True`).
- **Tested (SQLite-backed & Mocked DB Outage — `tests/test_phase_a_persistence.py`):** 5 passed (runbook/step restart recovery, pending/approved/rejected restart recovery, duplicate action prevention, concurrent approval rejection, explicit DB outage failure). Combined Phase A + Stages 4–8 suite: **25 passed in 5.98s**.
- **Unverified in Live Environment:** Live MySQL 8.x server round-trip (MySQL server was not running on `127.0.0.1:3306` during test execution).
