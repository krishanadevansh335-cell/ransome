# ARGUS Offline Operational Pipeline + Local AI Chat — Phase 1 Audit

**Branch:** `offline-pipeline-local-chat`
**ML Manifest:** [`docs/offline/ml_model_manifest.json`](./ml_model_manifest.json) (`208` files hashed with SHA-256; `ml_model/` untouched).

## 1. Outbound Network Calls & External Dependencies (Stages 1–8)

| Stage | File & Lines | Call / Dependency | Classification | Notes |
| --- | --- | --- | --- | --- |
| **Stage 1** | — | None | N/A | 100% local (`Watchdog`, `ml_model/predict.py`, `risk_engine.py`, `decoy_manager.py`, `network_monitor.py`, `sysmon_listener.py`). |
| **Stage 2** | — | None | N/A | 100% local (`evidence_collector.py`, `triage_engine.py`). |
| **Stage 3** | `backend/incident_investigator.py:1226-1254` | `urllib.request.urlopen` → `https://api.openai.com/v1/chat/completions` (`OPENAI_API_KEY`, `OPENAI_BASE_URL`) | **Optional** | External cloud LLM enrichment; deterministic `rulebook_v1` runs locally without it. |
| **Stage 3** | `backend/incident_investigator.py:1257-1280` | `urllib.request.urlopen` → `https://generativelanguage.googleapis.com/v1beta/models/...` (`GEMINI_API_KEY`, `GEMINI_MODEL`) | **Optional** | External cloud LLM enrichment; deterministic `rulebook_v1` runs locally without it. |
| **Stage 3** | `backend/incident_investigator.py:1200-1221` | `urllib.request.urlopen` → `OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`) | **Optional (Loopback)** | Local Ollama enrichment; configurable URL should be gated by egress guard. |
| **Stages 4–8** | — | None | N/A | 100% local (`runbook_engine.py`, `response_manager.py`, `incident_manager.py`, `soar_outbox.py`, `resolution_verifier.py`, `report_generator.py`). |
| **AI Infra** | `backend/ai/ollama_provider.py:34-41` | `urllib.request.urlopen` → `ARGUS_OLLAMA_BASE_URL` (`http://127.0.0.1:11434`) | **Optional (Loopback)** | Already enforces loopback in `LocalModelConfig`. |

## 2. Frontend External Assets
- `frontend/index.html:11-17`: `https://fonts.googleapis.com` and `https://fonts.gstatic.com` (**Optional** — system font fallback works offline).
- `frontend/src/components/Map.tsx:92`: `https://forge.butterfly-effect.dev` (**Optional** — unused when `ArgusApp` is active).

## 3. Local DB Dependencies
- `backend/database.py`: MySQL `127.0.0.1:3306` (`MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`), `ARGUS_REQUIRE_DB=1` fail-fast, `soar_outbox` deduplication (`ARGUS_DEDUPE_WINDOW_SECONDS=60`).

## 4. Migration Plan (Awaiting Approval for Phase 2)
1. **Phase 2 (Operational Offline Mode):**
   - Add `ARGUS_OFFLINE_MODE=true` (default) and `backend/egress_guard.py` allowing only loopback (`127.0.0.1`, `::1`, `localhost`) and raising `EgressBlockedError` for any non-loopback host.
   - Disable `_call_openai` and `_call_gemini` in `backend/incident_investigator.py` when `ARGUS_OFFLINE_MODE=true` (so Stage 3 uses `rulebook_v1` deterministically with zero external calls).
   - Add an offline end-to-end test monkeypatching `socket.socket.connect` to fail on any non-loopback address across Stages 1–8.
2. **Phase 3 (Local AI Chat `backend/ai_chat/`):**
   - Implement `local_llm_provider.py`, `chat_context_builder.py`, `chat_prompt.py`, `chat_output_validator.py`, `chat_service.py`, and `chat_routes.py` (read-only, ID-grounded, loopback-only, zero access to Stage 5 approval/execution).
3. **Phase 4 (Docs & Verification):**
   - Add `docs/offline/LOCAL_LLM_SETUP.md` and `docs/offline/OFFLINE_RUNTIME.md`, re-verify `ml_model_manifest.json`, and run all offline + chat tests.
