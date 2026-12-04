# F2.3 Diagnostic Finding: Why Isolated `FolderCheckSession` Scored 25-File `urandom` Bursts as ML `SAFE`

**Diagnostic script:** [`scripts/diagnostics/diagnose_folder_check.py`](../../scripts/diagnostics/diagnose_folder_check.py)

## Observed Measurements

Running 25 `os.urandom(4096)` `.txt` creations + `.locked` renames through [`BehavioralWindow`](../../ml_model/monitoring/behavioral_window.py) and [`UnifiedTelemetry`](../../ml_model/monitoring/unified_telemetry.py) produced:

| Scenario | Window (s) | Events | `renames_per_second` | ML `probability` (`threshold=0.69`) | ML `classification` | Layer 4 `risk_score` / `risk_level` | `triage` |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `folder_check_5s` (no Layer 6) | 5.0 | 75 | 5.00 | 0.442 | `SAFE` | 31.63 / `GUARDED` | Triggered in `F2.2` (`CRYPTO_RANSOMWARE`) |
| `window_30s_no_layer6` | 30.0 | 75 | 0.83 | 0.274 | `SAFE` | 20.89 / `LOW` | Skipped (no L6 + `LOW`) |
| `window_30s_with_layer6` (simulated L6A + L6B) | 30.0 | 75 | 0.83 | 0.272 | `SAFE` | 36.47 / `HIGH` (`RANSOMWARE_RISK`) | Corroborated via Layer 4 escalation |

## Root Causes

1. **Window-duration normalization dilutes rates over 30s vs 5s:** For the same 25-file burst (75 Watchdog events), rate features (`events_per_second`, `creations_per_second`, `modifications_per_second`, `renames_per_second`) scale as `N / duration_seconds` (`15.0/s` over 5s vs `2.5/s` over 30s).
2. **ML Random Forest probability (< `0.69` threshold) without multi-folder/process anomalies:** With `process_count=346`, `new_process_count=0`, `unique_extensions=2`, and `files_deleted=0`, the frozen 33-feature ML classifier assigns `0.272–0.442` (`SAFE`), below its `0.69` threshold.
3. **Missing Layer 6A/6B corroboration and high triage threshold prior to `F2.2`:** Before `F2.2`, `FolderCheckSession` hardcoded `layer6a={}`, `layer6b={}` and skipped triage below `HIGH`. Live `SystemMonitorService` correlates Layer 6A process anomalies and Layer 6B canary/decoy hits into Layer 4, escalating risk even when ML probability is sub-threshold.

## Resolution Policy (Frozen ML Contract Preserved)

Per ground rule 1, `ml_model/` feature extraction and thresholds remain unchanged. Instead:
- **`F2.2`**: `FolderCheckSession` now collects live Layer 6A/6B signals when `monitor_service` is running, exposes `signals_available`, and gates Stage 2 triage at `>= GUARDED` (`ARGUS_TRIAGE_MIN_RISK_LEVEL`).
- **`F2.4`**: `FolderCheckSession` runs a bounded read-only pre-existing indicator scan (`pre_existing_scan`) so static pre-existing high-entropy/ransom-note artifacts are surfaced even when zero live Watchdog events occur.
