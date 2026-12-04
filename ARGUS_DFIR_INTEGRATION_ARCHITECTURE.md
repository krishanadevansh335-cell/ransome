# ARGUS DFIR Integration Architecture

## Design Principle
ARGUS must **never** hard-depend on Chimera or Cerberus being installed on every endpoint. External DFIR tools sit behind a controlled **Adapter Layer** alongside ARGUS's native Python collectors (`backend/evidence_collector.py`). Raw forensic evidence is hashed (`sha256_integrity_hash`) and preserved immutably; AI-generated interpretations (`backend/incident_investigator.py`) are stored separately.

## Proposed Architecture

```mermaid
flowchart TD
    DET["Stage 1: ARGUS Detection Engine\n(backend/monitor.py + ml_model/predict.py)"] --> INC["ARGUS Incident Manager\n(Stage 6 Ticket Lifecycle)"]
    INC --> ORCH["Evidence Collection Orchestrator"]
    ORCH --> NAT["Native ARGUS Collector\n(backend/evidence_collector.py)"]
    ORCH --> CHIM["Chimera Adapter (Optional)\n(Invoke-WinArtifacts / LiveResponse)"]
    ORCH --> CERB["Cerberus Adapter (Optional)\n(Invoke-Vol3Analysis)"]
    NAT --> NORM["Evidence Normalization Layer\n(ARGUS_EVIDENCE_SCHEMA.json)"]
    CHIM --> NORM
    CERB --> NORM
    NORM --> STORE["Immutable Evidence Store\n(SHA-256 Integrity Hash + Provenance)"]
    STORE --> AI["Stage 3: AI Investigation Agent\n(backend/incident_investigator.py)"]
    AI --> RB["Stage 4: Runbook Engine\n(RootGuard-derived JSON Runbooks)"]
    RB --> APP["Stage 5: Human Approval Gate\n(Explicit Analyst Sign-Off)"]
    APP --> RESP["Stage 5: Response Execution\n(Controlled Containment)"]
    RESP --> VER["Stage 7: Resolution Verification\n(Post-Containment Checks)"]
    VER --> REP["Stage 8: Incident Report Generator\n(backend/report_generator.py)"]
```

## Fit with Current ARGUS Codebase
- **Fits cleanly** with `backend/` Flask blueprints: `evidence_collector.py` already acts as the native collector, and `incident_investigator.py` already consumes normalized JSON.
- **Security Boundary:** The AI agent only reads normalized JSON; it cannot invoke PowerShell, WinRM, or containment actions directly.
