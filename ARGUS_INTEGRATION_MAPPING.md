# ARGUS × RootGuard / Chimera / Cerberus – Integration Mapping

| ARGUS Stage | Existing ARGUS Functionality | RootGuard Resources | Chimera Modules | Cerberus Modules | Missing Functionality | Classification & Priority |
|---|---|---|---|---|---|---|
| **1. Detection** | Watchdog + `BehavioralWindow` + locked `RandomForestClassifier` (`backend/monitor.py`, `ml_model/predict.py`) | Detection engineering & KQL references | None | None | Multi-endpoint / KQL SIEM ingestion | **REFERENCE ONLY** · Low · P3 |
| **2. Evidence Collection** | `backend/evidence_collector.py` (`psutil` processes/sockets, `wevtutil`, `POST /api/evidence/collect`) | Artifact checklists | `Invoke-WinArtifacts.ps1`, `Invoke-WinLiveResponse.ps1`, `Invoke-MemoryCapture.ps1`, `Invoke-KapeWrapper.ps1` | `Invoke-WinArtifacts.ps1`, `Invoke-LiveResponse.ps1` (overlap) | Registry/Amcache/Shimcache, normalized evidence schema | **ADAPTER REQUIRED** · Medium · P1 |
| **3. AI Investigation** | `backend/incident_investigator.py` (`build_investigation_context`, `investigate_incident`, `POST /api/investigate`) | DFIR triage methodology | Feeds structured artifacts into Stage 3 | `Invoke-Vol3Analysis.ps1` (deep memory) | Volatility 3 memory findings as AI input | **ADAPTER REQUIRED** · High · P2 |
| **4. Runbook Selection** | None | Malware/ransomware investigation runbooks | None | None | Machine-readable JSON/YAML runbook engine | **CODE ADAPTATION** · Medium · P1 |
| **5. Response & Approval** | Toast notifications (`backend/windows_notifications.py`) | Containment & recovery checklists | None | None | Human approval queue + safe isolation executor | **REFERENCE ONLY** · High · P1 |
| **6. Ticket Generation** | `predictions` & `reports` tables (`database/schema.sql`) | Incident documentation templates | None | None | Persistent `incidents` / `tickets` lifecycle | **REFERENCE ONLY** · Medium · P0 |
| **7. Resolution Verification** | None | Post-containment verification checklists | Re-run live response checks | None | Automated post-isolation verification loop | **ADAPTER REQUIRED** · Medium · P2 |
| **8. Post-Incident Report** | `backend/report_generator.py` (PDF/JSON) | Post-incident reporting guidance | Raw evidence provenance | `Analyze-Results.ps1` (HTML report patterns) | Unified timeline, AI findings, approvals, verification | **CODE ADAPTATION** · Medium · P2 |
