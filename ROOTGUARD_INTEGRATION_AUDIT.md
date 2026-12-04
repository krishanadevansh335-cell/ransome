# ARGUS × RootGuard – Repository Analysis & Integration Feasibility Audit

**Audit Type:** Analysis-Only (No ARGUS code modified, no external scripts executed)  
**Repositories Inspected:** `_refs/RootGuard`, `_refs/Chimera`, `_refs/Cerberus`

---

## 1. Existing ARGUS Baseline
- **Stage 1 (Detection):** Complete (`backend/monitor.py`, `ml_model/predict.py`, `RandomForestClassifier` threshold `0.69`).
- **Stage 2 (Evidence Collection):** Native Python collector implemented (`backend/evidence_collector.py`, `POST /api/evidence/collect`) covering endpoint metadata, `psutil` process lineage (`children_by_ppid`), INET sockets, and `wevtutil` Windows Event Logs.
- **Stage 3 (AI Investigation):** Implemented (`backend/incident_investigator.py`, `POST /api/investigate`) with context pruning, LLM JSON analysis, and deterministic heuristic fallback.
- **Stages 4–7 (Runbooks, Approval/Response, Ticketing, Verification):** Not yet implemented.
- **Stage 8 (Reporting):** Partial (`backend/report_generator.py` PDF/JSON).

---

## 2. RootGuard Analysis (`_refs/RootGuard`)
- **Nature:** Markdown/GitBook cybersecurity knowledge base (`defensive-security/dfir/`, `detection-engineering/threat-detection/`, `knowledge-base/`).
- **Executable Code:** Only doc-linting scripts (`scripts/check_docs.py`, `scripts/check_editorial.py`).
- **Reusable Content:** DFIR ransomware investigation playbooks, patient-zero & lateral movement checklists, Windows forensic artifact references, and KQL detection queries.
- **Classification:** **REFERENCE ONLY** (playbooks can be adapted into machine-readable JSON/YAML runbooks for ARGUS Stage 4).
- **License:** No root `LICENSE` file found in `_refs/RootGuard`.

---

## 3. Chimera Analysis (`_refs/Chimera`)
- **Nature:** Modular PowerShell forensic triage & evidence acquisition framework (`Chimera.ps1`, `Modules/Windows/`, `Modules/Linux/`, `Modules/Common/`).
- **License:** MIT License (`Copyright (c) 2026 RootGuard`). Third-party binaries (e.g., KAPE, WinPMEM/DumpIt) are **not** covered by Chimera's MIT license and must be licensed/sourced separately.
- **Key Modules:**
  - `Invoke-WinLiveResponse.ps1`: Live Windows process, network, and volatile state collection. **ADAPTER REQUIRED** (Medium complexity; overlaps with ARGUS `evidence_collector.py` but adds deeper Windows live-response artifacts).
  - `Invoke-WinArtifacts.ps1`: Windows Registry, Event Logs, Amcache, Shimcache. **ADAPTER REQUIRED** (Medium complexity; high value for Stage 2 depth).
  - `Invoke-KapeWrapper.ps1`: Wraps KAPE (`kape.exe`). **ADAPTER REQUIRED** (High complexity; requires external KAPE binary & license).
  - `Invoke-MemoryCapture.ps1`: Volatile memory dump. **ADAPTER REQUIRED** (High complexity; requires Admin + external memory tool + large disk I/O).
  - `Invoke-RemoteWindows.ps1`: WinRM remote collection. **ADAPTER REQUIRED** (High complexity; requires WinRM & credential governance).
  - `Invoke-BrowserArtifacts.ps1`: Browser history/downloads. **CODE ADAPTATION** (Low/Medium).
  - `Invoke-LinuxLiveResponse.ps1` / `Invoke-LinuxMemCapture.ps1`: Linux triage. **NOT SUITABLE** for current Windows-focused ARGUS MVP.
- **Can Chimera become ARGUS's evidence collection subsystem?**  
  **No, not as a hard dependency.** Chimera requires PowerShell, Administrator privileges, and external binaries for KAPE/memory. It should sit behind an **optional Chimera Adapter** alongside ARGUS's native Python `evidence_collector.py`.

---

## 4. Cerberus Analysis (`_refs/Cerberus`)
- **Nature:** PowerShell remote/deep forensic investigation & reporting console (`Cerberus_Console.ps1`, `Modules/`).
- **License:** MIT License (`Copyright (c) 2026 Adrian Anglin`).
- **Key Modules:**
  - `Invoke-Vol3Analysis.ps1`: Volatility 3 memory analysis. **ADAPTER REQUIRED** (High complexity; unique value Chimera lacks).
  - `Analyze-Results.ps1`: Post-collection artifact analysis & HTML reporting. **CODE ADAPTATION** (Medium; useful patterns for Stage 8).
  - `Invoke-LiveResponse.ps1`, `Invoke-WinArtifacts.ps1`, `Invoke-KapeCollection.ps1`, `Invoke-MemoryCapture.ps1`, `Invoke-RemoteForensics.ps1`: **Substantial overlap with Chimera** — avoid duplicating these.

---

## 5. Security & Compatibility Audit (Mandatory)
- **PowerShell & Admin Privileges:** Chimera/Cerberus require PowerShell 5.1+/7+ and local Administrator rights for Registry/EventLog/Memory/KAPE access.
- **WinRM & Remote Execution Risks:** Remote WinRM introduces lateral-movement/credential-theft surface; must never store plaintext credentials or expose them to the AI model.
- **AI Agent Guardrails:** The AI agent (`incident_investigator.py`) must **never** execute arbitrary PowerShell or containment commands. All containment/isolation actions require **explicit human approval** (Stage 5).
- **Evidence Integrity:** Raw forensic outputs must be hashed (`sha256_integrity_hash`) at collection time and stored immutably; AI interpretations must be stored separately and never overwrite raw evidence.

---

## 6. Final Recommendation
1. **Greatest Value:** **Chimera** (for modular Windows artifact acquisition) + **RootGuard** (for structured DFIR runbook logic).
2. **Reuse:** Chimera `Invoke-WinArtifacts.ps1` (Registry/Amcache/Shimcache) via adapter; Cerberus `Invoke-Vol3Analysis.ps1` (optional deep memory); RootGuard ransomware playbooks (converted to JSON runbooks).
3. **Avoid Duplicating:** Do not duplicate Chimera's live-response/KAPE/memory modules from Cerberus, and do not replace ARGUS's lightweight native `psutil` collector (`backend/evidence_collector.py`).
4. **First Implementation Step:** Define `ARGUS_EVIDENCE_SCHEMA.json` and build the **Evidence Normalization Layer** + **RootGuard-derived JSON Runbooks** (Stage 4), then add an optional **Chimera Adapter**.
