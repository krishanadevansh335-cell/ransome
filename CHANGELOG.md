# ARGUS Changelog

## Unreleased / Phase 0-2 & Functional Audit Remediation

### Phase 0: Baseline & Hardening
- **T0.1**: Merged `alerts` table into `database/schema.sql`, added nullable `prediction_id` FK on `incidents`, added `docs/MYSQL_SETUP.md` (least-privilege `argus` user), and enforced fail-fast `ARGUS_REQUIRE_DB=1` in `backend/app.py`.
- **T0.2**: Fixed 4 failing tests (`tests/test_monitor.py`, `tests/test_portability_switching.py`, `tests/test_rename_e2e_verification.py`).
- **T0.3**: Replaced wildcard CORS with `ARGUS_CORS_ORIGINS` (default `http://localhost:5173`) and disabled Flask debug by default (`ARGUS_DEBUG=0`).

### Functional Audit Fixes (`F0.1`–`F2.6`)
- **F0.1**: Captured functional golden baseline snapshots under `tests/golden/functional/` via the API path.
- **F1.1**: Added `RansomwareType` enum (`INSUFFICIENT_EVIDENCE` + 4 attack types), `LEGACY_LABEL_MAP`, minimum-evidence gate, and `label_version: "2.0"` in `backend/triage_engine.py`.
- **F1.2**: Added `ARGUS_SETTINGS_PATH` isolation and `SystemMonitorService.is_ready` handshake in `backend/monitor.py`.
- **F2.1**: Unified `backend/rulebook_engine.py:triage_threat` on `classify_ransomware_type`.
- **F2.2**: Populated live Layer 6A/6B signals, `signals_available`, `classification_basis`, and `>= GUARDED` triage gate (`ARGUS_TRIAGE_MIN_RISK_LEVEL`) in `FolderCheckSession`.
- **F2.3**: Added `scripts/diagnostics/diagnose_folder_check.py` and `docs/findings/folder_check_safe_verdict.md`.
- **F2.4**: Added bounded read-only static pre-existing indicator scan (`pre_existing_scan`, `ARGUS_FOLDER_SCAN_MAX_FILES=1000`) to `FolderCheckSession`.
- **F2.5**: Added `missing_evidence`, deterministic `confidence_cap`, and `verdict: "insufficient_evidence"` on empty bundles in `backend/incident_investigator.py`.
- **F2.6**: Added opt-in idempotent Stage 6 incident creation (`ARGUS_FOLDER_CHECK_CREATES_INCIDENT=false`) in `FolderCheckSession`.

### Phase 1: Detection Coverage & Orchestration
- **T1.1**: Added `backend/services/decoy_manager.py` wrapping `ml_model.monitoring.honeypot.Honeypot` without a duplicate Watchdog observer, gated by `ARGUS_HONEYPOT_ENABLED`.
- **T1.2**: Added `backend/network_monitor.py` (`psutil.net_connections` delta watcher) wired into `backend/monitor.py`.
- **T1.3**: Added `backend/services/soar_outbox.py` + `soar_outbox` table chaining Stage 1 alerts through Stage 2–6 (with Stage 5 approval-request only, deduplication via `ARGUS_DEDUPE_WINDOW_SECONDS`, and `PARTIAL` failure handling).
- **T1.4**: Consolidated the 4-type x 4-phase rulebook catalog and `RulebookExecutor` into `backend/runbook_engine.py` with golden snapshot verification (`tests/golden/rulebooks_v1.json`).
- **T1.5**: Updated `backend/resolution_verifier.py` to poll live `psutil` PIDs and `monitor_service` FS events by default, marking caller overrides explicitly.
- **T1.6**: Registered `@pytest.mark.live` and added env-gated OpenAI + heuristic fallback tests in `tests/test_f2_5_and_t1_6_investigator.py`.

### Phase 2: Product Completeness
- **T2.1**: Added `GET /api/incidents/<id>/pdf` (`render_incident_pdf` via ReportLab) in `backend/report_generator.py` and `backend/routes/soar_routes.py` (54 total routes across 10 blueprints).
- **T2.2**: Added Stage 5 approval, rejection, dry-run execution, and verification UI (`frontend/src/argus/Stage5ApprovalPanel.tsx`) and adapter methods (`frontend/src/services/argusAdapter.ts`).
- **T2.3**: Added multi-root Watchdog monitoring via `ARGUS_MONITORED_DIRECTORIES` and `ARGUS_MONITOR_EXCLUDES` in `backend/monitor.py`.
- **T2.4**: Added Windows `backend/sysmon_listener.py` with `psutil` new-PID fallback and non-Windows no-op.
