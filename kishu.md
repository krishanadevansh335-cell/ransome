# kishu — Pushed Repository Inventory & Commit History

**Repository:** https://github.com/krishanadevansh335-cell/ransome.git (origin/main)  
**Latest Commit:** $(git rev-parse --short HEAD)  
**Total Tracked Files:** 7579 (ml_model/ untouched: 73 files)

## Recent Pushed Commits
```text
9f90c56 merge: integrate teammate rulebook_executor & Detection UI from 26444b0
a49d8e5 fix: wire socketService.subscribe in argusAdapter
b5c162d feat: make ArgusApp the default root dashboard
2525b57 chore: add unified ARGUS backend+frontend launcher
1164cd9 feat: restore frontend/src/argus console
8f6e569 fix: restore Stages 3-8, tests, pytest.ini, and argusAdapter
f4959bd Merge remote-tracking branch 'origin/main'
b06df87 chore: sync remaining working tree
7dc2f33 feat: implement ARGUS Stages 3-8, dashboard adapter, deadlock fix, and E2E tests
26444b0 feat: add automated response rulebook and triage contract (stages 2 & 3)
d79b019 feat: implement Stage 2 evidence collector, API route, and tests
73afb83 docs: add ARGUS implementation audit and roadmap
9507716 first commit
```

## Root Files & Launchers
- `.env.example`
- `.gitignore`
- `AGENTS.md`
- `ARGUS_DFIR_INTEGRATION_ARCHITECTURE.md`
- `ARGUS_EVIDENCE_SCHEMA.json`
- `ARGUS_FULL_AUDIT_README.md`
- `ARGUS_IMPLEMENTATION_AUDIT.md`
- `ARGUS_INTEGRATION_MAPPING.md`
- `ARGUS_INTEGRATION_ROADMAP.md`
- `CLIENT_START_HERE.txt`
- `LICENSE`
- `NOTICE`
- `README.md`
- `ROOTGUARD_INTEGRATION_AUDIT.md`
- `SETUP_RANSOMGUARD.bat`
- `START_ARGUS.bat`
- `START_ARGUS.ps1`
- `START_RANSOMGUARD.bat`
- `STOP_RANSOMGUARD.bat`
- `VERIFY_RANSOMGUARD.bat`
- `bhuudu.md`
- `cleanup_manifest_after.txt`
- `cleanup_manifest_before.txt`
- `project_manifest.sha256`
- `project_provenance.json`
- `pytest.ini`
- `requirements.txt`
- `setup_report.txt`

## Backend (ackend/)
- `backend/.env.example`
- `backend/__init__.py`
- `backend/app.py`
- `backend/database.py`
- `backend/demo_data.py`
- `backend/detection_service.py`
- `backend/evidence_collector.py`
- `backend/feature_extraction.py`
- `backend/incident_investigator.py`
- `backend/incident_manager.py`
- `backend/model_metadata.py`
- `backend/models/.gitkeep`
- `backend/monitor.py`
- `backend/predict.py`
- `backend/project_provenance.py`
- `backend/report_generator.py`
- `backend/requirements.txt`
- `backend/resolution_verifier.py`
- `backend/response_manager.py`
- `backend/routes/__init__.py`
- `backend/routes/auth_routes.py`
- `backend/routes/demo_routes.py`
- `backend/routes/detection_routes.py`
- `backend/routes/evidence_routes.py`
- `backend/routes/investigation_routes.py`
- `backend/routes/monitor_routes.py`
- `backend/routes/prediction_routes.py`
- `backend/routes/report_routes.py`
- `backend/routes/runbook_routes.py`
- `backend/routes/soar_routes.py`
- `backend/rulebook_engine.py`
- `backend/runbook_engine.py`
- `backend/socket_events.py`
- `backend/triage_engine.py`
- `backend/windows_notifications.py`

## Database (database/)
- `database/migrate_layer5.sql`
- `database/schema.sql`

## Frontend Source (rontend/src/)
- `frontend/src/App.tsx`
- `frontend/src/argus/Charts.tsx`
- `frontend/src/argus/Glass.tsx`
- `frontend/src/argus/LiquidGlass.tsx`
- `frontend/src/argus/Terrain.tsx`
- `frontend/src/argus/contracts.ts`
- `frontend/src/argus/demo.ts`
- `frontend/src/argus/main.tsx`
- `frontend/src/argus/modules.tsx`
- `frontend/src/argus/style.css`
- `frontend/src/components/BehaviorProfile.tsx`
- `frontend/src/components/ConsoleShell.tsx`
- `frontend/src/components/DetectionModal.tsx`
- `frontend/src/components/DetectionTimeline.tsx`
- `frontend/src/components/ErrorBoundary.tsx`
- `frontend/src/components/LiveEventStream.test.ts`
- `frontend/src/components/LiveEventStream.tsx`
- `frontend/src/components/LocationActivity.tsx`
- `frontend/src/components/MLInference.tsx`
- `frontend/src/components/ManusDialog.tsx`
- `frontend/src/components/Map.tsx`
- `frontend/src/components/RiskIndicator.tsx`
- `frontend/src/components/SecurityState.tsx`
- `frontend/src/components/SignalRail.tsx`
- `frontend/src/components/ThreatState.tsx`
- `frontend/src/components/TopNav.tsx`
- `frontend/src/components/ui/accordion.tsx`
- `frontend/src/components/ui/alert-dialog.tsx`
- `frontend/src/components/ui/alert.tsx`
- `frontend/src/components/ui/aspect-ratio.tsx`
- `frontend/src/components/ui/avatar.tsx`
- `frontend/src/components/ui/badge.tsx`
- `frontend/src/components/ui/breadcrumb.tsx`
- `frontend/src/components/ui/button-group.tsx`
- `frontend/src/components/ui/button.tsx`
- `frontend/src/components/ui/calendar.tsx`
- `frontend/src/components/ui/card.tsx`
- `frontend/src/components/ui/carousel.tsx`
- `frontend/src/components/ui/chart.tsx`
- `frontend/src/components/ui/checkbox.tsx`
- `frontend/src/components/ui/collapsible.tsx`
- `frontend/src/components/ui/command.tsx`
- `frontend/src/components/ui/context-menu.tsx`
- `frontend/src/components/ui/dialog.tsx`
- `frontend/src/components/ui/drawer.tsx`
- `frontend/src/components/ui/dropdown-menu.tsx`
- `frontend/src/components/ui/empty.tsx`
- `frontend/src/components/ui/field.tsx`
- `frontend/src/components/ui/form.tsx`
- `frontend/src/components/ui/hover-card.tsx`
- `frontend/src/components/ui/input-group.tsx`
- `frontend/src/components/ui/input-otp.tsx`
- `frontend/src/components/ui/input.tsx`
- `frontend/src/components/ui/item.tsx`
- `frontend/src/components/ui/kbd.tsx`
- `frontend/src/components/ui/label.tsx`
- `frontend/src/components/ui/menubar.tsx`
- `frontend/src/components/ui/navigation-menu.tsx`
- `frontend/src/components/ui/pagination.tsx`
- `frontend/src/components/ui/popover.tsx`
- `frontend/src/components/ui/progress.tsx`
- `frontend/src/components/ui/radio-group.tsx`
- `frontend/src/components/ui/resizable.tsx`
- `frontend/src/components/ui/scroll-area.tsx`
- `frontend/src/components/ui/select.tsx`
- `frontend/src/components/ui/separator.tsx`
- `frontend/src/components/ui/sheet.tsx`
- `frontend/src/components/ui/sidebar.tsx`
- `frontend/src/components/ui/skeleton.tsx`
- `frontend/src/components/ui/slider.tsx`
- `frontend/src/components/ui/sonner.tsx`
- `frontend/src/components/ui/spinner.tsx`
- `frontend/src/components/ui/switch.tsx`
- `frontend/src/components/ui/table.tsx`
- `frontend/src/components/ui/tabs.tsx`
- `frontend/src/components/ui/textarea.tsx`
- `frontend/src/components/ui/toggle-group.tsx`
- `frontend/src/components/ui/toggle.tsx`
- `frontend/src/components/ui/tooltip.tsx`
- `frontend/src/const.ts`
- `frontend/src/contexts/ThemeContext.tsx`
- `frontend/src/data/mockData.ts`
- `frontend/src/hooks/useComposition.ts`
- `frontend/src/hooks/useMobile.tsx`
- `frontend/src/hooks/usePersistFn.ts`
- `frontend/src/index.css`
- `frontend/src/lib/utils.ts`
- `frontend/src/main.tsx`
- `frontend/src/pages/Dashboard.tsx`
- `frontend/src/pages/Detection.tsx`
- `frontend/src/pages/History.tsx`
- `frontend/src/pages/Home.tsx`
- `frontend/src/pages/LiveMonitoring.tsx`
- `frontend/src/pages/Login.tsx`
- `frontend/src/pages/MLEngine.tsx`
- `frontend/src/pages/NotFound.tsx`
- `frontend/src/pages/Settings.tsx`
- `frontend/src/services/api.ts`
- `frontend/src/services/argusAdapter.ts`
- `frontend/src/services/authApi.ts`
- `frontend/src/services/detectionApi.ts`
- `frontend/src/services/monitoringApi.ts`
- `frontend/src/services/predictionApi.ts`
- `frontend/src/services/reportApi.ts`
- `frontend/src/services/socketService.ts`

## Scripts (scripts/)
- `scripts/check_requirements.bat`
- `scripts/demo_all_4_threats_all_stages.py`
- `scripts/run.bat`
- `scripts/run_all.ps1`
- `scripts/setup.bat`
- `scripts/setup_client.ps1`
- `scripts/stop.bat`
- `scripts/stop_all.ps1`
- `scripts/train_model.bat`
- `scripts/verify_installation.ps1`

## Tests (	ests/)
- `tests/test_api.py`
- `tests/test_argus_3x_e2e.py`
- `tests/test_argus_pipeline_e2e.py`
- `tests/test_auth.py`
- `tests/test_crud_regressions.py`
- `tests/test_database.py`
- `tests/test_demo_api.py`
- `tests/test_demo_routes.py`
- `tests/test_evidence_collector.py`
- `tests/test_features.py`
- `tests/test_full_4_threats_all_stages.py`
- `tests/test_full_integration.py`
- `tests/test_gap_fixes.py`
- `tests/test_incident_107_report.pdf`
- `tests/test_incident_investigator.py`
- `tests/test_micro_probe.py`
- `tests/test_monitor.py`
- `tests/test_phase_a_persistence.py`
- `tests/test_portability_switching.py`
- `tests/test_prediction.py`
- `tests/test_rename_e2e_verification.py`
- `tests/test_reporting_and_pdf_consistency.py`
- `tests/test_runbook_engine.py`
- `tests/test_stages_4_to_7.py`
- `tests/test_stages_5_to_8_live_verification.py`
- `tests/test_triage_and_rulebook.py`
- `tests/test_windows_notification_manual.py`
- `tests/test_windows_notifications.py`
