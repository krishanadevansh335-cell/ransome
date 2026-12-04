# ARGUS – Completed Work Summary (`bhuudu`)

This document summarizes what has been completed in the ARGUS ransomware detection, evidence collection, and AI investigation pipeline.

## Completed Stages

### Stage 1: Ransomware Activity Detection (Complete)
- Real-time filesystem monitoring via `watchdog` (`backend/monitor.py`) with a 30-second `BehavioralWindow` (`ml_model/monitoring/behavioral_window.py`).
- 33-feature extraction and locked `RandomForestClassifier` inference (`ml_model/predict.py`, threshold `0.69`).
- Risk/alert engine, MySQL persistence (`database/schema.sql`), Socket.IO live streaming (`backend/socket_events.py`), and Windows 10/11 Toast notifications (`backend/windows_notifications.py`).
- `ml_model/` remains completely untouched.

### Stage 2: Additional Evidence Collection (Complete)
- **Collector (`backend/evidence_collector.py`):**
  - `collect_endpoint_metadata()`: Hostname, platform, architecture, current user, and UTC ISO-8601 timestamp.
  - `collect_processes()`: Active processes (`pid`, `ppid`, `name`, `exe`, `cmdline`, `created_at`, `username`) + `children_by_ppid` parent-child lineage map, with `AccessDenied` / `NoSuchProcess` resilience.
  - `collect_network_connections()`: Active INET TCP/UDP sockets (`pid`, `type`, `laddr`, `raddr`, `status`) with privilege-safe error handling.
  - `collect_windows_event_logs()`: Queries Security, System, Application, and Sysmon logs via `wevtutil` with XPath time-window filtering, `EVENT_ID_MAP` normalization, and graceful fallback on non-Windows/unprivileged hosts.
  - `collect_evidence_bundle()`: Correlates Stage 1 filesystem events with processes, network sockets, and Windows Event Logs (`correlated_pids`, `correlated_exes`, `suspicious_processes`, `external_connections_count`).
- **API Route (`backend/routes/evidence_routes.py`):** `GET`/`POST /api/evidence/collect` registered in `backend/app.py`.
- **Tests (`tests/test_evidence_collector.py`):** Unit tests for lineage, `AccessDenied` resilience, network serialization, Windows Event Log fallback, PID correlation, and `/api/evidence/collect`.

### Stage 3: AI-Powered Incident Investigation (Complete)
- **Investigator (`backend/incident_investigator.py`):**
  - `build_investigation_context()`: Prunes unrelated idle processes while preserving flagged PIDs, parent-child lineage, active/external sockets, suspicious command lines, and high-signal Event Logs.
  - `investigate_incident()`: Sends the condensed context to an OpenAI-compatible LLM (`OPENAI_API_KEY`) for strict JSON DFIR output (`verdict`, `confidence_score`, `severity`, `attack_chain_summary`, `mitre_techniques`, `indicators_of_compromise`, `recommended_containment`, `confirmed_facts`, `ai_hypotheses`), with a deterministic `_heuristic_fallback()` when the LLM is unavailable.
- **API Route (`backend/routes/investigation_routes.py`):** `POST /api/investigate` registered in `backend/app.py`.
- **Tests (`tests/test_incident_investigator.py`):** Unit tests for context pruning, mocked LLM parsing, heuristic fallback, and `/api/investigate`.

### Audit & Reference Setup
- **Audit Report:** `ARGUS_IMPLEMENTATION_AUDIT.md` documents the full 8-stage architecture, gaps, and roadmap.
- **Reference Repositories:** Cloned into `_refs/` and ignored in `.gitignore`.
