# ARGUS — Two-Console, Two-Laptop Ransomware Detection & Incident Response System

> **Project Goal:** Build and verify ARGUS as a **two-console, two-laptop distributed incident-response system** powered by **Supabase** (PostgreSQL + Realtime + Private Storage + Auth + RLS) as the central communication layer.
>
> - **Laptop A (User Console — Endpoint / Customer Side):** Executes Stages 1–2 (`ml_model/` RandomForest detection + evidence collection & triage), buffers tickets locally when offline, and ships SHA-256–verified evidence & tickets to Supabase.
> - **Laptop B (Agentic AI SOC Console — Analyst / Response Side):** Runs a continuous background acquisition worker + SOC UI coordinating Stages 3–8 (Investigation, Runbook selection, Human-approved SOAR Response, Persistence, Verification, Reporting, and AI Chatbot), then pushes status updates, reports, and sanitized final AI replies back to Laptop A.
> - **Important Constraint:** Laptop A and Laptop B **must not share a local SQLite database file**. SQLite on Laptop A is strictly for local offline buffering / outbox persistence; Supabase PostgreSQL is the single source of truth across machines.

---

## 1. Architecture Overview

```text
┌─────────────────────────────────────┐         ┌──────────────────────────────────────┐
│  LAPTOP A — ARGUS User Console      │         │  LAPTOP B — ARGUS Agentic SOC        │
│  (Protected Endpoint / Customer)    │         │  (Continuous Worker + Analyst UI)    │
│                                     │         │                                      │
│  • Stage 1: RandomForest Detection  │         │  • Continuous Ticket Worker (daemon) │
│  • Stage 2: Evidence & Triage       │         │  • Stage 3: AI Investigation & LWR   │
│  • Local Monitor & Alert UI         │         │  • Stage 4: Runbook Selection        │
│  • SHA-256 Packaging + Local SQLite │         │  • Stage 5: Human Approval & SOAR    │
│    Offline Outbox Buffer            │         │  • Stage 6: Incident Persistence     │
└─────────────────┬───────────────────┘         │  • Stage 7: Resolution Verification  │
                  │ Authenticated HTTPS         │  • Stage 8: PDF Report & Closure     │
                  │ (Anon/User JWT + Outbox)    │  • Dual-Channel AI Chatbot           │
                  ▼                             └──────────────────┬───────────────────┘
┌──────────────────────────────────────────────────────────────────▼───────────────────┐
│                      SUPABASE — Central Communication Layer                          │
│                                                                                      │
│  • PostgreSQL (RLS-enforced tables + atomic ticket claiming + workflow state)        │
│  • Realtime   (Live ticket notifications, status progress, closure alerts)           │
│  • Storage    (Private buckets for Stage 1–2 evidence bundles & Stage 8 PDF reports) │
│  • Auth       (Tenant/User JWTs on Laptop A; Service/Analyst auth on Laptop B)       │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

### Continuous Worker Decision
**Laptop B must run a continuous backend acquisition worker** independently of whether the Agentic Dashboard browser UI is open. Realtime events act only as a wake-up signal; actual ticket acquisition **must use an atomic database claim** in PostgreSQL (`UPDATE ... WHERE status = 'open' AND assigned_worker IS NULL RETURNING *`) so reconnects or duplicate Realtime events never trigger duplicate investigations.

---

## 2. Shared 10-Step Incident Lifecycle

| Step | Laptop A — User Dashboard | Supabase Layer | Laptop B — Agentic Dashboard |
|---|---|---|---|
| 1 | Detect ransomware (Stage 1 `RandomForestClassifier`, 33 features) | — | — |
| 2 | Collect telemetry & YARA triage + SHA-256 hashes (Stage 2) | — | — |
| 3 | Persist to local SQLite outbox & submit ticket via HTTPS | Insert into `tickets` & `stage_evidence`; emit Realtime event | Worker receives Realtime notification |
| 4 | Display ticket status: `open` / submitted | Atomic worker claim (`investigating`) | Worker acquires & locks ticket |
| 5 | Listen for Realtime progress updates | Store findings & confidence | Execute **Stage 3** Investigation & LWR |
| 6 | Display live investigation progress | Store `response_plans` | Execute **Stage 4** Runbook Selection |
| 7 | Receive approval/action progress updates | Store `approvals` & `execution_logs` | Execute **Stage 5** Human Approval & Response |
| 8 | Receive resolution status | Persist audit trail & verification check | Execute **Stage 6** Persistence & **Stage 7** Verification |
| 9 | Receive private signed notification/link for summary report | Store report metadata & private PDF object | Generate **Stage 8** Technical & Customer PDF Reports |
| 10 | Display sanitized Customer AI Final Reply | Mark `closed`, emit Realtime closure notification | Authorize & close ticket (blocked if Stage 7 verification failed) |

### Ticket Status State Machine
`open` → `investigating` → (`closed` if benign/false positive) OR (`awaiting_approval` → `in_response` → `resolved` → `closed`).
- Transitions are strictly one-directional.
- Recurrences on a previously closed file create a **new ticket** linked via `related_incident_id`.
- Failed Stage 7 verification **blocks** automatic transition to `closed`.

---

## 3. Central Supabase Data Model (Normalized Schema)

All tables use UUID primary keys, `organization_id` / `device_id` scoping, and ISO 8601 UTC timestamps rather than stuffing an entire investigation into one JSON column:

| Table | Purpose |
|---|---|
| `organizations` | Customer / tenant records |
| `devices` | Registered endpoint laptops (`device_id`, `organization_id`, hostname, last seen) |
| `tickets` | Core incident record (`id`, `organization_id`, `device_id`, `source`, `status`, `related_incident_id`, `claimed_by`, `claimed_at`, timestamps) |
| `stage_evidence` | Stage 1–2 detection scores, telemetry metadata, storage path, and **SHA-256 integrity hash** |
| `investigation_results` | Stage 3 AI investigator findings and Log/Watchdog Report (LWR) |
| `classifications` | Malware family / corruption classification and confidence score |
| `response_plans` | Stage 4 matched runbook and recommended containment/remediation actions |
| `approvals` | Stage 5 explicit human approval/rejection records (`approved_by`, timestamp, decision) |
| `execution_logs` | Stage 5 action execution results and rollback/error details |
| `verification_results` | Stage 7 post-response verification verdict (must pass before closure) |
| `incident_reports` | Stage 8 report metadata & private Storage object path |
| `ticket_messages` | Per-ticket messages segregated by channel (`internal_analyst` vs `customer_facing`) |
| `ticket_events` | Immutable chronological audit timeline of all status & workflow transitions |

---

## 4. Non-Negotiable Security & Reliability Rules

1. **Tenant Isolation (RLS):** Row-Level Security enabled and tested on all exposed tables; Laptop A users can only read/write their own organization/device tickets and customer-safe views.
2. **Agent Authorization:** Only Laptop B's authenticated service backend holds elevated/service-role credentials; browser bundles never contain service-role keys.
3. **Evidence Integrity:** Compute SHA-256 checksums on Laptop A before upload; verify hashes on Laptop B immediately after downloading from private Storage.
4. **Private Storage Only:** Evidence archives and Stage 8 PDF reports live in private Supabase Storage buckets accessed via short-lived signed URLs or authenticated backend proxies—never public URLs.
5. **Reliable Delivery & Idempotency:** Laptop A writes outbound submissions to a local SQLite outbox with idempotency keys, exponential backoff retries, and delivery acknowledgements.
6. **Offline Resilience:** When Laptop A loses network connectivity, tickets and evidence queue locally in SQLite and flush automatically upon reconnect.
7. **Human-in-the-Loop Safety:** Stage 5 containment/destructive actions require explicit human approval before execution.
8. **Verification Gate:** Stage 7 verification failures prevent ticket closure (`resolved` → `closed` blocked).
9. **AI Chatbot Isolation (Two Separate Channels):**
   - **Internal Analyst Channel (Laptop B only):** Full access to LWR, raw forensic evidence, YARA hits, and response plans; can explain and draft actions, **cannot** mutate evidence, classifications, approvals, or execution state directly.
   - **Customer-Facing Channel (Laptop A):** Receives only sanitized customer-safe incident summary, what ARGUS did, current risk, recovery status, and recommended next steps—never internal analyst notes, raw forensics, or secrets.
10. **ML Model Protection:** Files under `ml_model/` remain completely frozen and unmodified.

---

## 5. Completion Roadmap & Acceptance Checklist (`/goal`)

Use this checklist as the completion definition for the full two-laptop system:

- [ ] **Phase 1 — Supabase Foundation (Schema, Auth, RLS, Private Storage)**
  - [ ] Create SQL migrations in `database/` for all 13 normalized tables (`organizations` through `ticket_events`).
  - [ ] Enable and test Row-Level Security (RLS) policies enforcing tenant isolation and internal-vs-customer `ticket_messages` separation.
  - [ ] Configure private Storage buckets (`evidence-bundles`, `incident-reports`) with strict access policies.
  - [ ] Provision Auth roles/claims separating Laptop A endpoint clients from Laptop B SOC agent backend.

- [ ] **Phase 2 — Laptop A Endpoint Producer & Offline Outbox**
  - [ ] Keep `ml_model/` untouched; run Stages 1–2 locally (`backend/monitor.py`, `backend/evidence_collector.py`).
  - [ ] Build local SQLite outbox table (`outbox_queue`) for offline buffering, idempotency keys, retries, and ack tracking.
  - [ ] Compute SHA-256 checksums for evidence bundles before uploading to Supabase private Storage.
  - [ ] Subscribe User Console to Realtime updates for submitted tickets, status progress, closure notifications, and customer-safe AI replies.

- [ ] **Phase 3 — Laptop B Continuous SOC Worker & Atomic Ticket Acquisition**
  - [ ] Implement standalone continuous worker process (`backend/worker.py`) running independently of the Agentic UI.
  - [ ] Subscribe to Supabase Realtime for instant wake-up + periodic fallback polling.
  - [ ] Acquire open tickets via atomic PostgreSQL compare-and-set claim (preventing duplicate concurrent runs).
  - [ ] Download evidence from private Storage and verify SHA-256 hash integrity before starting Stage 3.

- [ ] **Phase 4 — Stages 3–8 Pipeline & Progress Sync on Laptop B**
  - [ ] Persist Stage 3 (`investigation_results`, `classifications`) and Stage 4 (`response_plans`) directly to Supabase.
  - [ ] Enforce Stage 5 explicit human approval (`approvals`) before executing response actions (`execution_logs`).
  - [ ] Record Stage 6 audit trail (`ticket_events`) and enforce Stage 7 (`verification_results`) pass gate before closure.
  - [ ] Generate Stage 8 PDF reports (`incident_reports` + private Storage upload) and customer closure notification.

- [ ] **Phase 5 — Isolated Dual-Channel AI Chatbot**
  - [ ] Wire Internal Analyst chat (`channel = 'internal_analyst'`) on Laptop B with read-only context over telemetry, LWR, and response plan.
  - [ ] Wire Customer-Facing AI reply generator (`channel = 'customer_facing'`) producing plain-language summary, actions taken, risk, recovery status, and next steps without leaking internal notes or forensics.

- [ ] **Phase 6 — Two-Laptop End-to-End Verification**
  - [ ] Test offline buffering on Laptop A (disconnect network → trigger Stage 1–2 → reconnect → verify idempotent delivery).
  - [ ] Test atomic claim & duplicate-notification resilience on Laptop B.
  - [ ] Test RLS cross-tenant isolation (User X cannot read User Y tickets, internal chat, or private files).
  - [ ] Execute full 10-step live scenario across Laptop A and Laptop B and verify Stage 8 report & customer AI summary arrival on Laptop A.

---

## 6. Current Local Prototype Quick Start (Single-Machine Dev Mode)

While transitioning from local prototype mode to the Supabase two-laptop architecture above:

```powershell
# Terminal 1 — Backend (Flask + Socket.IO + RandomForest)
.\.venv\Scripts\python.exe backend\app.py

# Terminal 2 — Frontend (ARGUS Dashboard)
pnpm --dir frontend dev
```

Open `http://localhost:5173/argus`.
