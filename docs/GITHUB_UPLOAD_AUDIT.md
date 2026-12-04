# ARGUS — Complete Project Audit, GitHub Preparation and Controlled Rebranding Report

**Product Name:** ARGUS  
**Product Description:** Intelligent Ransomware Detection & Monitoring System  
**Baseline Reference:** Delivered Client Implementation (formerly RansomGuard AI)  
**Audit Date:** November 12, 2026  
**Auditor:** Antigravity Engineering AI Assistant  

---

## Executive Summary

This audit assesses the complete repository codebase, runtime architecture, ML inference assets, test coverage, security hygiene, and GitHub upload readiness for **ARGUS — Intelligent Ransomware Detection & Monitoring System**. 

The delivered implementation has been fully preserved as a rock-solid baseline. Controlled product rebranding from *RansomGuard AI* to *ARGUS* has been applied across all primary user-facing interfaces (HTML titles, metadata, top navigation bar, login screen, settings view, console shells, and modal dialogs) with zero disruption to underlying backend endpoints, database schemas, environment variables, or locked ML detection algorithms.

---

## 1. Complete Project Architecture Summary

ARGUS is a multi-layered, real-time ransomware early-detection and behavioral monitoring platform:

1. **Frontend Architecture (`frontend/`):**
   - **Framework:** React 19 + TypeScript + Vite + Tailwind CSS + Lucide Icons + Shadcn UI primitives.
   - **Pages:**
     - `Dashboard`: High-level security posture, live threat indicators, signal activity, and rapid detection modal triggers.
     - `LiveMonitoring`: Real-time filesystem observation stream, event metrics, geographic/system activity maps, and directory selector.
     - `Detection`: Dual-capability analysis — interactive 30s isolated folder behavioral observation and safe static file entropy inspection (with NO execution).
     - `MLEngine`: Detailed Layer 3 Random Forest metrics (Accuracy: 97.14%, Recall: 96.97%, Specificity: 97.30%, Precision: 96.97%, F1: 96.97%), confusion matrix, and feature importance.
     - `History`: Historical threat and incident report archive with live search, filtering, and downloadable PDF forensic reports.
     - `Settings`: Protected directory configuration, native Windows folder picker, monitoring thresholds, and Windows desktop toast notification preferences.
     - `Login`: Clean authentication portal with JWT stub integration and analyst session management.

2. **Backend Architecture (`backend/`):**
   - **Framework:** Python Flask with Flask-CORS, Flask-SocketIO (WebSocket push), PyJWT, and Watchdog filesystem monitoring.
   - **API Endpoints:**
     - `GET /api/health`: Backend service and MySQL health status.
     - `GET /api/monitoring/state`, `GET /api/monitoring/events`: Live filesystem stream from Watchdog observer.
     - `POST /api/settings`, `POST /api/directory`, `POST /api/browse-directory`: Directory configuration with native Windows Tkinter folder picker.
     - `POST /api/predict`: Live inference via locked 33-feature Layer 3 model pipeline.
     - `POST /api/detection/folder/start`, `GET /api/detection/folder/<id>`: Quick behavioral observation session.
     - `POST /api/detection/file`: Safe static inspection (entropy, file size, SHA256 hash).
     - `GET /api/reports`, `GET /api/reports/<id>`, `GET /api/reports/<id>/pdf`: Forensic threat reports and ReportLab PDF streaming.
     - `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`: JWT-based analyst session management.
     - `POST /api/demo/run`, `POST /api/demo/stop`, `GET /api/demo/status`: Safe 5-phase behavioral escalation simulation.
     - `POST /api/notifications/test`: Windows 10/11 Action Center toast test via `winotify`.

3. **Database Architecture (`database/`):**
   - **Engine:** MySQL 8.0+ (InnoDB, UTF8mb4).
   - **Core Tables:** `users` (credentials and roles), `monitoring_logs` (filesystem events), `predictions` (inference records), `reports` (threat incidents and JSON summaries), `alerts` (Layer 5 severity escalation and recommended actions).
   - **Graceful Portability:** Database service automatically operates in resilient fallback mode if MySQL is not running or unconfigured.

4. **Machine Learning Pipeline (`ml_model/`):**
   - **Model Format:** Scikit-Learn `RandomForestClassifier` serialized via `joblib`.
   - **Artifacts:**
     - Production Model: `ml_model/models/layer3_model.joblib` (670 KB).
     - Preprocessor: `ml_model/processed/layer3_prepared/preprocessing_pipeline.joblib` (7.4 KB).
     - Model Metadata: `ml_model/models/layer3_metadata.json` (2.5 KB).
   - **Feature Ordering:** Exactly 33 canonical behavioral features (`file_rename_count`, `entropy_delta_avg`, `rapid_sequential_mods`, `suspicious_extension_ratio`, etc.).
   - **Decision Threshold:** Locked at `0.69` for optimal balance between high recall and minimal false positives.

---

## 2. Implemented Feature Inventory

| Category | Feature Description | Status | Verification Detail |
|---|---|---|---|
| **Filesystem Monitoring** | Real-time Watchdog event capture (create, modify, move, delete) | Implemented and Verified | Verified via `test_monitor.py` and `test_rename_e2e_verification.py` |
| **ML Inference** | Locked 33-feature Layer 3 Random Forest inference engine | Implemented and Verified | Verified via `test_prediction.py` and `test_features.py` (passes with threshold 0.69) |
| **Behavioral Window** | 30-second rolling telemetry window aggregating multi-layer metrics | Implemented and Verified | Verified via `BehavioralWindow` unit tests |
| **Safe Static File Check** | Safe entropy and cryptographic hash calculation without executing file | Implemented and Verified | Verified via `backend/detection_service.py` |
| **Windows Toast Alerts** | Native Windows 10/11 Action Center notifications via Winotify | Implemented and Verified | Verified via `test_windows_notifications.py` (cooldown and severity rules pass) |
| **Forensic PDF Reports** | Dynamic ReportLab incident report generation and download | Implemented and Verified | Verified via `test_reporting_and_pdf_consistency.py` |
| **5-Phase Safe Demo** | Harmless simulated ransomware escalation sequence over WebSockets | Implemented and Verified | Verified via `test_demo_routes.py` and `test_demo_api.py` |
| **Authentication** | JWT analyst token generation, verification, and session persistence | Implemented and Verified | Verified via `test_auth.py` |
| **Desktop Directory Picker**| Native OS folder selection dialog (`tkinter.filedialog`) | Implemented and Verified | Tested via `/api/browse-directory` endpoint |
| **Database Persistence** | MySQL schema + fallback in-memory handling | Implemented and Verified | Verified via `test_database.py` and `test_portability_switching.py` |

---

## 3. Security and Privacy Audit Findings

A comprehensive scan across all 419 files in the repository identified the following items requiring attention prior to publishing to a public GitHub repository:

1. **Active Local Environment (`.env` in project root):**
   - **Location:** `.env` (Line 15, Line 20)
   - **Finding:** Contains active local environment variables including `MYSQL_PASSWORD=[REDACTED]` and `SECRET_KEY=[REDACTED]`.
   - **Classification:** **CATEGORY 3 — DO NOT UPLOAD**.
   - **Action:** Must remain strictly excluded via `.gitignore`. A sanitized template `.env.example` already exists and is safe for repository inclusion.

2. **Hardcoded Fallback Secret in Source Code:**
   - **Location:** `backend/routes/auth_routes.py` (Line 20)
   - **Finding:** `SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")`.
   - **Status:** Standard development fallback. While safe for demo usage, documentation must advise changing this secret in production deployments.

3. **Client / Local Test Directories:**
   - **Location:** `RG_CASHCAT_TEST/` (Contains simulated `.locked` dummy files) and `RG_REPORT_SCREENSHOT_TEST/` (Contains test docx and csv files).
   - **Finding:** Local test directories created during client demonstration.
   - **Classification:** **CATEGORY 3 — DO NOT UPLOAD**.
   - **Action:** Exclude from GitHub repository upload.

4. **Runtime Logs and Process State:**
   - **Location:** `runtime_logs/launcher.log`, `runtime_logs/ransom_guard_processes.json`.
   - **Finding:** Generated local runtime state and process IDs.
   - **Classification:** **CATEGORY 3 — DO NOT UPLOAD**.
   - **Action:** Exclude from GitHub repository upload.

5. **Client Operational Manifests and Guides:**
   - **Location:** `CLIENT_START_HERE.txt`, `cleanup_manifest_before.txt`, `cleanup_manifest_after.txt`, `setup_report.txt`.
   - **Finding:** Contains delivery artifacts and operational setup instructions mentioning client installation paths.
   - **Classification:** **CATEGORY 2 — UPLOAD AFTER REVIEW**.
   - **Action:** Review to ensure no proprietary client hostnames or paths are exposed before public release.

---

## 4. Model and Dataset Audit

1. **Production Runtime Inference Model:**
   - **Model File:** `ml_model/models/layer3_model.joblib` (670 KB, 685,945 bytes).
   - **Preprocessors:** `ml_model/processed/layer3_prepared/preprocessing_pipeline.joblib` (7.4 KB, 7,570 bytes).
   - **Metadata:** `ml_model/models/layer3_metadata.json` (2.5 KB).
   - **Necessity:** **CRITICAL / REQUIRED**. The backend API (`backend/predict.py`) dynamically loads this model on initialization. If omitted, production prediction endpoints will fail.
   - **GitHub Action:** Because `layer3_model.joblib` is under 1 MB, it can and should be included directly in the repository by whitelisting it in `.gitignore`.

2. **Large / Alternative Model Artifacts:**
   - **Artifact:** `ml_model/models/mlran_random_forest.joblib` (11.4 MB).
   - **Necessity:** Optional / Evaluation only. Not loaded by the production backend.
   - **Recommendation:** Keep excluded unless explicitly required for model lineage documentation.

3. **Training Datasets (`ml_model/dataset/`):**
   - **Size:** 85 files, 107.68 MB total.
   - **Contents:** Public / research dataset collection scripts (MLRan, AVClass labels, Marauder logs).
   - **Classification:** **CATEGORY 2 — UPLOAD AFTER REVIEW**.
   - **Recommendation:** Do NOT upload raw training datasets directly to GitHub due to repository bloat (exceeds 100 MB). Provide download instructions or release via Git LFS / Zenodo / GitHub Releases if redistribution rights permit. Runtime inference does NOT require the training datasets.

---

## 5. Existing .gitignore Assessment and Proposed Correction

### Current .gitignore Flaws:
1. `ml_model/models/*` and `*.joblib` blanket exclusions accidentally hide the **production runtime model** (`layer3_model.joblib`), which will break backend inference when cloned from GitHub.
2. `ml_model/processed/*` excludes `ml_model/processed/layer3_prepared/preprocessing_pipeline.joblib`, which is also mandatory for production inference.
3. Missing exclusions for runtime logs (`runtime_logs/`), client testing folders (`RG_CASHCAT_TEST/`, `RG_REPORT_SCREENSHOT_TEST/`), and local Python test artifacts.

### Recommended Corrected `.gitignore`:
```gitignore
# =================================================================
# ARGUS — Production Git Ignore Specification
# =================================================================

# Python & Environment
__pycache__/
*.py[cod]
*$py.class
*.so
.Python
env/
venv/
.venv/
ENV/
*.egg-info/
.pytest_cache/

# Active Secrets & Local Config (NEVER COMMIT)
.env
.env.local
.env.development.local
.env.test.local
.env.production.local

# Node & Frontend Build
frontend/node_modules/
node_modules/
dist/
build/
.pnpm-debug.log*
npm-debug.log*
yarn-debug.log*
yarn-error.log*

# Runtime Logs & Operational State
*.log
logs/
runtime_logs/
monitoring/logs/

# Client Simulation & Temporary Test Workspaces
RG_CASHCAT_TEST/
RG_REPORT_SCREENSHOT_TEST/
tests/test_incident_*_report.pdf

# IDE & OS Files
.vscode/
.idea/
*.swp
*.swo
.DS_Store
Thumbs.db

# Large Datasets (Review & host on Releases/LFS)
ml_model/dataset/
ml_model/processed/X_*.csv
ml_model/processed/y_*.csv

# Model Artifacts: Exclude large/raw binaries, but WHITELIST runtime inference model
*.joblib
*.pkl
*.h5
*.onnx

# Explicitly whitelist the locked Layer 3 production inference artifacts
!ml_model/models/layer3_model.joblib
!ml_model/models/layer3_metadata.json
!ml_model/processed/layer3_prepared/preprocessing_pipeline.joblib
!ml_model/processed/layer3_prepared/preprocessing_metadata.json
!ml_model/processed/layer3_training/validation_model_comparison.csv
```

---

## 6. Controlled Rebranding Summary (RansomGuard AI -> ARGUS)

The following UI components and public-facing elements have been systematically rebranded to:
**ARGUS — Intelligent Ransomware Detection & Monitoring System**

- `frontend/index.html`: Browser tab title updated to `ARGUS — Intelligent Ransomware Detection & Monitoring System`, meta description updated.
- `frontend/src/components/TopNav.tsx`: Brand lockup updated to `ARGUS AI`.
- `frontend/src/pages/Login.tsx`: Login header and lockups updated to `ARGUS / 01`, `ARGUS AI`, and product tagline updated.
- `frontend/src/pages/Settings.tsx`: Security folder monitoring description updated to `ARGUS continuously watches this folder...`.
- `frontend/src/components/ConsoleShell.tsx`: Terminal brand tag updated to `ARGUS Intelligent Ransomware Detection & Monitoring`.
- `frontend/src/components/DetectionModal.tsx`: Behavioral observation description updated to `ARGUS will monitor this folder in an isolated 30-second observation window...`.

*Note:* All internal module paths, database column names, API contracts, and historical provenance files have been strictly preserved to maintain full backward compatibility and system stability.

---

## 7. Complete File and Folder Classification Inventory

The following table accounts for every file in the project workspace (419 files total):

| File / Folder | Purpose | Size | Classification | Reason / Action |
|---|---|---|---|---|
| `.env` | Active environment configuration file with sensitive passwords | 580 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude via .gitignore. Provide sanitized .env.example instead. |
| `.env.example` | Root repository configuration / documentation | 593 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `.gitignore` | Root repository configuration / documentation | 665 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `AGENTS.md` | Root repository configuration / documentation | 3.2 KB | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `CLIENT_START_HERE.txt` | Client delivery manifests and operational setup guide | 2.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client-specific references before repository publication. |
| `LICENSE` | Root repository configuration / documentation | 0 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `NOTICE` | Root repository configuration / documentation | 473 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `README.md` | Root repository configuration / documentation | 0 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `RG_CASHCAT_TEST\test1.locked` | Local client test simulation directory containing mock .locked files | 51 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `RG_CASHCAT_TEST\test2.locked` | Local client test simulation directory containing mock .locked files | 51 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `RG_CASHCAT_TEST\test3.locked` | Local client test simulation directory containing mock .locked files | 51 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `RG_CASHCAT_TEST\test4.locked` | Local client test simulation directory containing mock .locked files | 51 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `RG_CASHCAT_TEST\test5.locked` | Local client test simulation directory containing mock .locked files | 51 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `RG_REPORT_SCREENSHOT_TEST\dataset_analysis_v2.csv` | Local test files used for client reporting and verification | 40 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `RG_REPORT_SCREENSHOT_TEST\document_sample.docx` | Local test files used for client reporting and verification | 95 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude from GitHub repository. |
| `SETUP_RANSOMGUARD.bat` | Deployment, execution, and verification automation scripts | 174 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `START_RANSOMGUARD.bat` | Deployment, execution, and verification automation scripts | 270 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `STOP_RANSOMGUARD.bat` | Deployment, execution, and verification automation scripts | 166 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `VERIFY_RANSOMGUARD.bat` | Deployment, execution, and verification automation scripts | 193 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `backend\.env.example` | Flask API backend, services, routing, and adapters | 281 B | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\__init__.py` | Flask API backend, services, routing, and adapters | 3 B | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\app.py` | Flask API backend, services, routing, and adapters | 4.9 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\database.py` | Flask API backend, services, routing, and adapters | 5.7 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\demo_data.py` | Flask API backend, services, routing, and adapters | 6.1 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\detection_service.py` | Flask API backend, services, routing, and adapters | 16.7 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\feature_extraction.py` | Flask API backend, services, routing, and adapters | 5.4 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\model_metadata.py` | Flask API backend, services, routing, and adapters | 5.9 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\models\.gitkeep` | Flask API backend, services, routing, and adapters | 0 B | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\monitor.py` | Flask API backend, services, routing, and adapters | 40.0 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\predict.py` | Flask API backend, services, routing, and adapters | 11.6 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\project_provenance.py` | Flask API backend, services, routing, and adapters | 303 B | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\report_generator.py` | Flask API backend, services, routing, and adapters | 22.8 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\requirements.txt` | Flask API backend, services, routing, and adapters | 114 B | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\__init__.py` | Flask API backend, services, routing, and adapters | 3 B | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\auth_routes.py` | Flask API backend, services, routing, and adapters | 7.8 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\demo_routes.py` | Flask API backend, services, routing, and adapters | 7.7 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\detection_routes.py` | Flask API backend, services, routing, and adapters | 3.1 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\monitor_routes.py` | Flask API backend, services, routing, and adapters | 2.5 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\prediction_routes.py` | Flask API backend, services, routing, and adapters | 8.5 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\routes\report_routes.py` | Flask API backend, services, routing, and adapters | 6.6 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\socket_events.py` | Flask API backend, services, routing, and adapters | 5.7 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `backend\windows_notifications.py` | Flask API backend, services, routing, and adapters | 13.9 KB | **CATEGORY 1 — UPLOAD** | Essential backend application source code. |
| `cleanup_manifest_after.txt` | Client delivery manifests and operational setup guide | 2.5 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client-specific references before repository publication. |
| `cleanup_manifest_before.txt` | Client delivery manifests and operational setup guide | 14.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client-specific references before repository publication. |
| `database\migrate_layer5.sql` | MySQL schemas and Layer 5 alert table migrations | 1004 B | **CATEGORY 1 — UPLOAD** | Essential database persistence definitions. |
| `database\schema.sql` | MySQL schemas and Layer 5 alert table migrations | 3.0 KB | **CATEGORY 1 — UPLOAD** | Essential database persistence definitions. |
| `docs\architecture\.gitkeep` | Architecture, research, testing and UML documentation | 0 B | **CATEGORY 4 — OPTIONAL** | Helpful portfolio documentation. |
| `docs\research\.gitkeep` | Architecture, research, testing and UML documentation | 0 B | **CATEGORY 4 — OPTIONAL** | Helpful portfolio documentation. |
| `docs\testing\.gitkeep` | Architecture, research, testing and UML documentation | 0 B | **CATEGORY 4 — OPTIONAL** | Helpful portfolio documentation. |
| `docs\uml\.gitkeep` | Architecture, research, testing and UML documentation | 0 B | **CATEGORY 4 — OPTIONAL** | Helpful portfolio documentation. |
| `frontend\.env.example` | Frontend project manifest, build configuration and lockfile | 44 B | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\AI-RANSOMWARE-INTEGRATION.md` | Frontend project manifest, build configuration and lockfile | 14.2 KB | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\README.md` | Frontend project manifest, build configuration and lockfile | 2.0 KB | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\index.html` | Frontend project manifest, build configuration and lockfile | 1.2 KB | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\package.json` | Frontend project manifest, build configuration and lockfile | 3.3 KB | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\patches\wouter@3.7.1.patch` | React/Vite TypeScript frontend source code and UI assets | 918 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\pnpm-lock.yaml` | Frontend project manifest, build configuration and lockfile | 256.5 KB | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\public\.gitkeep` | React/Vite TypeScript frontend source code and UI assets | 0 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\public\__manus__\debug-collector.js` | React/Vite TypeScript frontend source code and UI assets | 24.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\public\__manus__\version.json` | React/Vite TypeScript frontend source code and UI assets | 57 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\public\assets\ransomguard-activity-glow.png` | React/Vite TypeScript frontend source code and UI assets | 4.00 MB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\public\assets\ransomguard-console-texture.png` | React/Vite TypeScript frontend source code and UI assets | 2.30 MB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\public\assets\ransomguard-mark.png` | React/Vite TypeScript frontend source code and UI assets | 2.48 MB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\public\assets\ransomguard-ml-texture.png` | React/Vite TypeScript frontend source code and UI assets | 2.27 MB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\App.tsx` | React/Vite TypeScript frontend source code and UI assets | 3.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\BehaviorProfile.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.4 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ConsoleShell.tsx` | React/Vite TypeScript frontend source code and UI assets | 981 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\DetectionModal.tsx` | React/Vite TypeScript frontend source code and UI assets | 39.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\DetectionTimeline.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ErrorBoundary.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\LiveEventStream.test.ts` | React/Vite TypeScript frontend source code and UI assets | 2.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\LiveEventStream.tsx` | React/Vite TypeScript frontend source code and UI assets | 7.1 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\LocationActivity.tsx` | React/Vite TypeScript frontend source code and UI assets | 5.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\MLInference.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ManusDialog.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\Map.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.8 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\RiskIndicator.tsx` | React/Vite TypeScript frontend source code and UI assets | 636 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\SecurityState.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\SignalRail.tsx` | React/Vite TypeScript frontend source code and UI assets | 540 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ThreatState.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\TopNav.tsx` | React/Vite TypeScript frontend source code and UI assets | 16.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\accordion.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\alert-dialog.tsx` | React/Vite TypeScript frontend source code and UI assets | 3.8 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\alert.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\aspect-ratio.tsx` | React/Vite TypeScript frontend source code and UI assets | 269 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\avatar.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.1 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\badge.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\breadcrumb.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\button-group.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\button.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\calendar.tsx` | React/Vite TypeScript frontend source code and UI assets | 7.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\card.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\carousel.tsx` | React/Vite TypeScript frontend source code and UI assets | 5.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\chart.tsx` | React/Vite TypeScript frontend source code and UI assets | 9.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\checkbox.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\collapsible.tsx` | React/Vite TypeScript frontend source code and UI assets | 791 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\command.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\context-menu.tsx` | React/Vite TypeScript frontend source code and UI assets | 8.1 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\dialog.tsx` | React/Vite TypeScript frontend source code and UI assets | 5.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\drawer.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\dropdown-menu.tsx` | React/Vite TypeScript frontend source code and UI assets | 8.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\empty.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\field.tsx` | React/Vite TypeScript frontend source code and UI assets | 5.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\form.tsx` | React/Vite TypeScript frontend source code and UI assets | 3.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\hover-card.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\input-group.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\input-otp.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\input.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\item.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.4 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\kbd.tsx` | React/Vite TypeScript frontend source code and UI assets | 866 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\label.tsx` | React/Vite TypeScript frontend source code and UI assets | 602 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\menubar.tsx` | React/Vite TypeScript frontend source code and UI assets | 8.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\navigation-menu.tsx` | React/Vite TypeScript frontend source code and UI assets | 6.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\pagination.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\popover.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\progress.tsx` | React/Vite TypeScript frontend source code and UI assets | 731 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\radio-group.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.4 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\resizable.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\scroll-area.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\select.tsx` | React/Vite TypeScript frontend source code and UI assets | 6.1 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\separator.tsx` | React/Vite TypeScript frontend source code and UI assets | 690 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\sheet.tsx` | React/Vite TypeScript frontend source code and UI assets | 4.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\sidebar.tsx` | React/Vite TypeScript frontend source code and UI assets | 21.4 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\skeleton.tsx` | React/Vite TypeScript frontend source code and UI assets | 279 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\slider.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\sonner.tsx` | React/Vite TypeScript frontend source code and UI assets | 561 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\spinner.tsx` | React/Vite TypeScript frontend source code and UI assets | 335 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\switch.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.1 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\table.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.4 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\tabs.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\textarea.tsx` | React/Vite TypeScript frontend source code and UI assets | 2.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\toggle-group.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\toggle.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\components\ui\tooltip.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.8 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\const.ts` | React/Vite TypeScript frontend source code and UI assets | 689 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\contexts\ThemeContext.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.4 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\data\mockData.ts` | React/Vite TypeScript frontend source code and UI assets | 3.0 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\hooks\useComposition.ts` | React/Vite TypeScript frontend source code and UI assets | 2.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\hooks\useMobile.tsx` | React/Vite TypeScript frontend source code and UI assets | 584 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\hooks\usePersistFn.ts` | React/Vite TypeScript frontend source code and UI assets | 471 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\index.css` | React/Vite TypeScript frontend source code and UI assets | 40.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\lib\utils.ts` | React/Vite TypeScript frontend source code and UI assets | 169 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\main.tsx` | React/Vite TypeScript frontend source code and UI assets | 157 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\Dashboard.tsx` | React/Vite TypeScript frontend source code and UI assets | 17.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\Detection.tsx` | React/Vite TypeScript frontend source code and UI assets | 12.2 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\History.tsx` | React/Vite TypeScript frontend source code and UI assets | 16.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\Home.tsx` | React/Vite TypeScript frontend source code and UI assets | 905 B | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\LiveMonitoring.tsx` | React/Vite TypeScript frontend source code and UI assets | 13.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\Login.tsx` | React/Vite TypeScript frontend source code and UI assets | 5.1 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\MLEngine.tsx` | React/Vite TypeScript frontend source code and UI assets | 14.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\NotFound.tsx` | React/Vite TypeScript frontend source code and UI assets | 1.7 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\pages\Settings.tsx` | React/Vite TypeScript frontend source code and UI assets | 16.9 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\api.ts` | React/Vite TypeScript frontend source code and UI assets | 1.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\authApi.ts` | React/Vite TypeScript frontend source code and UI assets | 1.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\detectionApi.ts` | React/Vite TypeScript frontend source code and UI assets | 4.5 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\monitoringApi.ts` | React/Vite TypeScript frontend source code and UI assets | 4.8 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\predictionApi.ts` | React/Vite TypeScript frontend source code and UI assets | 13.6 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\reportApi.ts` | React/Vite TypeScript frontend source code and UI assets | 1.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\src\services\socketService.ts` | React/Vite TypeScript frontend source code and UI assets | 2.3 KB | **CATEGORY 1 — UPLOAD** | Essential application source code. |
| `frontend\tsconfig.json` | Frontend project manifest, build configuration and lockfile | 414 B | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `frontend\vite.config.ts` | Frontend project manifest, build configuration and lockfile | 385 B | **CATEGORY 1 — UPLOAD** | Essential for reproducible frontend builds. |
| `ml_model\README.md` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\__init__.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\alert_engine.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 17.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\analysis\analyze_features.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 17.2 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\analysis\feature_behavior_summary.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 9.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\analysis\feature_mapping.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 41.2 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\analysis\top_features_analysis.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 3.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\compare_layer3_thresholds.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 16.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\data\layer2\layer2_features.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 938 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\data\layer2\layer2_features.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 1.3 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 4.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\avclass_marauder.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 842.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\avclass_ransomware_family_labelling.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 846.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\file_hash_calculator.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 2.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\software_informer_scraper.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 6.5 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\virusshare_scraper.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 23.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\1_sample_collection_scripts\virustotal_report_download.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 12.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\2_collected_samples_metadata\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 5.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\2_collected_samples_metadata\goodware_samples_description.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 700.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\2_collected_samples_metadata\mlran_dataset_metadata.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.23 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\2_collected_samples_metadata\ransomware_samples_families_description.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 14.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\3_cuckoo_submission_automation\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\3_cuckoo_submission_automation\extraction\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 4.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\3_cuckoo_submission_automation\extraction\custom\__init__.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 42 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\3_cuckoo_submission_automation\extraction\custom\resultextraction.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 7.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\3_cuckoo_submission_automation\submit\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 4.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\3_cuckoo_submission_automation\submit\submit_samples_cuckoo.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\1_api_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 2.4 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\2_registry_keys_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\3_file_operations_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\4_directory_operations_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 2.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\5_strings_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\6_network_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\7_system_resources_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\8_dropped_file_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\9_signature_parser.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 744 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\combined_parser.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 466.5 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10002.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 174.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10003.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 2.18 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10005.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.84 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10007.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 156.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10008.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 8.92 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10011.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 65.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10012.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.40 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10013.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 462.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10014.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.78 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10015.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 98.4 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10016.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 8.40 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10017.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.31 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10021.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 10.89 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10022.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 264.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10025.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 450.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10026.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 528.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10027.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.27 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10028.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.24 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10029.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.38 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\4_cuckoo_parser_scripts\json_reports\10030.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.35 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\5_mlran_dataset\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 279 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\0_1_EDA.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.45 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\0_2_Train_Test_Split_by_Type.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 588.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\1a_FS_MI.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 87.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\1b_FS_ChiSquare.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 56.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\1c_baseline_ML.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.11 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\2_Impact_FS.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 980.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\3_Features_XAI.ipynb` | Raw / external ML training dataset (MLRan / AVClass samples) | 42.53 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\MLRan_X_test_RFE.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 935.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\MLRan_X_train_RFE.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 3.65 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\MLRan_labels.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 63.5 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\RFE_selected_feature_names_dic.json` | Raw / external ML training dataset (MLRan / AVClass samples) | 29.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\mlran_dataset_metadata.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.23 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\type_test_sampleids.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 6.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\FS_MLRan_Datasets\type_train_sampleids.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 26.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 16 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\1_baseline\bin_class_stage1_MI_001.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 725 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\1_baseline\bin_class_stage1_MI_01.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 723 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\2_Impact_FS\binary_rfe_results.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 723 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\2_Impact_FS\family_rfe_results.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 5.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\2_Impact_FS\family_rfe_results2.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\2_Impact_FS\rfe_balance_accuracy.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 16.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\2_Impact_FS\rfe_balance_accuracy_new.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 14.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\2_Impact_FS\types_rfe_results.csv` | Raw / external ML training dataset (MLRan / AVClass samples) | 1.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\first_submission_date.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 14.4 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\first_submission_date.png` | Raw / external ML training dataset (MLRan / AVClass samples) | 34.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\goodware_category.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 50.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\goodware_category.png` | Raw / external ML training dataset (MLRan / AVClass samples) | 83.5 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\ransomware_family.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 21.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\ransomware_family.png` | Raw / external ML training dataset (MLRan / AVClass samples) | 367.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\ransomware_source.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 16.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\ransomware_source.png` | Raw / external ML training dataset (MLRan / AVClass samples) | 45.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\ransomware_type.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 15.0 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\ransomware_type.png` | Raw / external ML training dataset (MLRan / AVClass samples) | 36.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\software_type.pdf` | Raw / external ML training dataset (MLRan / AVClass samples) | 12.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\6_experiments\outputs\EDA\software_type.png` | Raw / external ML training dataset (MLRan / AVClass samples) | 35.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset\MLRan\README.md` | Raw / external ML training dataset (MLRan / AVClass samples) | 4.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset_collection\__init__.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 351 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset_collection\dataset_writer.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 6.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset_collection\workloads_benign.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 5.3 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\dataset_collection\workloads_ransomware_sim.py` | Raw / external ML training dataset (MLRan / AVClass samples) | 4.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify licensing, dataset redistribution rights and size limits (107 MB). Recommend external data release if redistribution allowed. |
| `ml_model\demo_file_5.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 40 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluate_layer3_final.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 11.3 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluate_model.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 19.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\.gitkeep` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\confusion_matrix.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 92 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\evaluation_results.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 1.3 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\feature_importance.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 16.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\precision_recall_curve.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 6.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\precision_recall_curve.png` | ML feature extraction, risk engine, alert engine, and inference scripts | 90.1 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\predictions.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 9.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\roc_curve.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 5.4 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\evaluation\roc_curve.png` | ML feature extraction, risk engine, alert engine, and inference scripts | 136.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_extraction\__init__.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_extraction\entropy.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 2.8 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_extraction\feature_extractor.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 10.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_extraction\feature_schema.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 13.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_extraction\file_features.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 17.1 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_extraction\process_features.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 14.7 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\feature_selection.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\generate_layer2_dataset.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 58.8 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\inspect_dataset.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 8.8 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\lock_layer3_model.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 9.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\models\.gitkeep` | Alternative / large model artifact (mlran_random_forest.joblib 11.9MB) | 0 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review necessity; not used in deployed production Layer 3 pipeline. |
| `ml_model\models\feature_importance.csv` | Baseline models and feature importance matrix from ML evaluation | 14.2 KB | **CATEGORY 4 — OPTIONAL** | Optional portfolio artifacts demonstrating comparative ML performance. |
| `ml_model\models\layer3_baseline_model.joblib` | Baseline models and feature importance matrix from ML evaluation | 669.9 KB | **CATEGORY 4 — OPTIONAL** | Optional portfolio artifacts demonstrating comparative ML performance. |
| `ml_model\models\layer3_logistic_regression_baseline.joblib` | Baseline models and feature importance matrix from ML evaluation | 2.4 KB | **CATEGORY 4 — OPTIONAL** | Optional portfolio artifacts demonstrating comparative ML performance. |
| `ml_model\models\layer3_metadata.json` | Production locked Layer 3 Random Forest model artifact and metadata | 2.5 KB | **CATEGORY 1 — UPLOAD** | Essential for backend ML prediction pipeline. Whitelist in .gitignore. |
| `ml_model\models\layer3_model.joblib` | Production locked Layer 3 Random Forest model artifact and metadata | 669.9 KB | **CATEGORY 1 — UPLOAD** | Essential for backend ML prediction pipeline. Whitelist in .gitignore. |
| `ml_model\models\mlran_random_forest.joblib` | Alternative / large model artifact (mlran_random_forest.joblib 11.9MB) | 11.39 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review necessity; not used in deployed production Layer 3 pipeline. |
| `ml_model\monitoring\__init__.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\behavioral_window.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 15.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\feature_storage.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 9.4 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\honeypot.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 17.8 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\layer2_storage.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 9.4 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\alerts\alerts.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 86.6 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\alerts\layer5_test_alerts.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 3.4 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\behavioral_features.log` | Local log file | 9.3 KB | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude via .gitignore. |
| `ml_model\monitoring\logs\feature_vectors\layer2_features.csv` | ML feature extraction, risk engine, alert engine, and inference scripts | 6.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\feature_vectors\layer2_features.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 34.6 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\filesystem_events.log` | Local log file | 3.5 KB | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude via .gitignore. |
| `ml_model\monitoring\logs\telemetry\honeypot_events.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 2.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\telemetry\system_activity.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 911 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\unified_telemetry\quick_checks.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 14.3 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\logs\unified_telemetry\unified_telemetry.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 607.4 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\system_activity_monitor.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 14.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\telemetry_storage.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 6.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_6c_live\alerts.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 733 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_6c_live\unified_telemetry.jsonl` | ML feature extraction, risk engine, alert engine, and inference scripts | 5.1 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\demo_file_1.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 118 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\demo_file_2.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 38 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\demo_file_4.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 40 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\demo_file_5.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 40 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\test.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 56 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\test1.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 56 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\test3.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 56 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\test_folder\test4.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 56 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\unified_telemetry.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 27.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\monitoring\watchdog_monitor.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 16.1 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\optimize_layer3_threshold.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 14.5 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\predict.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 19.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\predict_test.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\prepare_layer2_dataset.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 22.6 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\preprocess.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 7.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\preprocess_layer3.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 22.8 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\processed\.gitkeep` | Processed training feature splits (X_train, X_test, etc.) | 0 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\X_test.csv` | Processed training feature splits (X_train, X_test, etc.) | 924.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\X_train.csv` | Processed training feature splits (X_train, X_test, etc.) | 3.60 MB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\X_train_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 92.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\feature_names.txt` | Processed training feature splits (X_train, X_test, etc.) | 3.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\X_test_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 26.4 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\X_train_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 33.1 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\X_validation_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 16.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\split_manifest.json` | Processed training feature splits (X_train, X_test, etc.) | 3.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\test_metadata.csv` | Processed training feature splits (X_train, X_test, etc.) | 33.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\train_metadata.csv` | Processed training feature splits (X_train, X_test, etc.) | 41.6 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\validation_metadata.csv` | Processed training feature splits (X_train, X_test, etc.) | 20.8 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\y_test_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 394 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\y_train_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 487 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer2_prepared\y_validation_33.csv` | Processed training feature splits (X_train, X_test, etc.) | 217 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\layer3_prepared\X_test_processed.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 80.6 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\X_train_processed.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 100.6 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\X_validation_processed.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 44.1 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\preprocessing_metadata.json` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 4.7 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\preprocessing_pipeline.joblib` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 7.4 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\processed_feature_names.txt` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 928 B | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\y_test.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 394 B | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\y_train.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 487 B | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_prepared\y_validation.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 217 B | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\baseline_training_metadata.json` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 3.2 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\final_test_results.json` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 1.2 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\optimized_model_comparison.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 316 B | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\optimized_model_comparison.json` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 1.7 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\real_vector_prediction_test.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 5.1 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\threshold_optimization_summary.json` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 1.1 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\threshold_results_logisticregression.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 9.5 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\threshold_results_randomforestclassifier.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 10.2 KB | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\layer3_training\validation_model_comparison.csv` | Locked Layer 3 preprocessor pipeline, feature metadata, and training validation records | 603 B | **CATEGORY 1 — UPLOAD** | Essential for ML inference pipeline execution. Include in repository. |
| `ml_model\processed\y_test.csv` | Processed training feature splits (X_train, X_test, etc.) | 2.9 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\processed\y_train.csv` | Processed training feature splits (X_train, X_test, etc.) | 11.5 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Verify redistribution rights; not required for runtime inference. |
| `ml_model\requirements.txt` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\risk_engine.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 22.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\test_predict_real_vectors.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 13.2 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\tests\__init__.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 0 B | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\tests\test_6c_live.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 25.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\tests\test_layer2.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 12.0 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\tests\test_layer2_live.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 15.7 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\train_layer3.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 22.2 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\train_model.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 12.9 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `ml_model\validate_layer2_dataset.py` | ML feature extraction, risk engine, alert engine, and inference scripts | 16.7 KB | **CATEGORY 1 — UPLOAD** | Core ML inference and decision engine source code. |
| `monitoring\logs\feature_vectors\layer2_features.csv` | Monitoring service configuration and test workspace | 11.0 KB | **CATEGORY 1 — UPLOAD** | Essential runtime monitoring configuration. |
| `monitoring\logs\feature_vectors\layer2_features.jsonl` | Monitoring service configuration and test workspace | 72.5 KB | **CATEGORY 1 — UPLOAD** | Essential runtime monitoring configuration. |
| `monitoring\logs\unified_telemetry\unified_telemetry.jsonl` | Monitoring service configuration and test workspace | 0 B | **CATEGORY 1 — UPLOAD** | Essential runtime monitoring configuration. |
| `monitoring\settings.json` | Monitoring service configuration and test workspace | 547 B | **CATEGORY 1 — UPLOAD** | Essential runtime monitoring configuration. |
| `project_manifest.sha256` | Root repository configuration / documentation | 15.7 KB | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `project_provenance.json` | Root repository configuration / documentation | 589 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `project_report_screenshots\Figure_7_10_Rename_Simulation.png` | High-resolution UI and threat investigation dashboard screenshots | 1.19 MB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_1_Overview_Dashboard.png` | High-resolution UI and threat investigation dashboard screenshots | 858.3 KB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_2_Live_Monitoring.png` | High-resolution UI and threat investigation dashboard screenshots | 841.3 KB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_3_Event_Stream_Detail.png` | High-resolution UI and threat investigation dashboard screenshots | 841.3 KB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_4_Threat_Investigation.png` | High-resolution UI and threat investigation dashboard screenshots | 1.16 MB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_5_ML_Engine.png` | High-resolution UI and threat investigation dashboard screenshots | 936.9 KB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_6_Incident_History.png` | High-resolution UI and threat investigation dashboard screenshots | 1.19 MB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\Figure_7_7_Settings_Directory.png` | High-resolution UI and threat investigation dashboard screenshots | 1.08 MB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `project_report_screenshots\SCREENSHOT_MANIFEST.txt` | High-resolution UI and threat investigation dashboard screenshots | 5.5 KB | **CATEGORY 4 — OPTIONAL** | Sanitized portfolio visual assets. Include in README / documentation. |
| `ransomware_notes\RANSOMWARE PUBLIC DATASET.txt` | Ransomware threat research notes and complete client report PDF | 59.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client confidentiality, proprietary attribution, or threat intelligence sensitivity. |
| `ransomware_notes\Ransomware_Complete_Report.pdf` | Ransomware threat research notes and complete client report PDF | 973.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client confidentiality, proprietary attribution, or threat intelligence sensitivity. |
| `ransomware_notes\ransomware1 - Windows PowerShell.txt` | Ransomware threat research notes and complete client report PDF | 141.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client confidentiality, proprietary attribution, or threat intelligence sensitivity. |
| `ransomware_notes\ransomware2 - Windows PowerShell.txt` | Ransomware threat research notes and complete client report PDF | 1.2 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client confidentiality, proprietary attribution, or threat intelligence sensitivity. |
| `ransomware_notes\ransomware3 - Windows PowerShell.txt` | Ransomware threat research notes and complete client report PDF | 77.7 KB | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client confidentiality, proprietary attribution, or threat intelligence sensitivity. |
| `requirements.txt` | Root repository configuration / documentation | 437 B | **CATEGORY 1 — UPLOAD** | Project configuration. |
| `runtime_logs\launcher.log` | Local runtime execution logs and process tracking PID file | 490 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude via .gitignore. |
| `runtime_logs\ransom_guard_processes.json` | Local runtime execution logs and process tracking PID file | 105 B | **CATEGORY 3 — DO NOT UPLOAD** | Keep local. Exclude via .gitignore. |
| `scripts\check_requirements.bat` | Deployment, execution, and verification automation scripts | 0 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\run.bat` | Deployment, execution, and verification automation scripts | 0 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\run_all.ps1` | Deployment, execution, and verification automation scripts | 7.8 KB | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\setup.bat` | Deployment, execution, and verification automation scripts | 0 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\setup_client.ps1` | Deployment, execution, and verification automation scripts | 18.8 KB | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\stop.bat` | Deployment, execution, and verification automation scripts | 0 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\stop_all.ps1` | Deployment, execution, and verification automation scripts | 3.4 KB | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\train_model.bat` | Deployment, execution, and verification automation scripts | 0 B | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `scripts\verify_installation.ps1` | Deployment, execution, and verification automation scripts | 8.5 KB | **CATEGORY 1 — UPLOAD** | Essential setup and run orchestration. |
| `setup_report.txt` | Client delivery manifests and operational setup guide | 747 B | **CATEGORY 2 — UPLOAD AFTER REVIEW** | Review for client-specific references before repository publication. |
| `tests\test_api.py` | Automated pytest test suite and integration verifications | 0 B | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_auth.py` | Automated pytest test suite and integration verifications | 3.7 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_crud_regressions.py` | Automated pytest test suite and integration verifications | 1.8 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_database.py` | Automated pytest test suite and integration verifications | 5.9 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_demo_api.py` | Automated pytest test suite and integration verifications | 2.6 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_demo_routes.py` | Automated pytest test suite and integration verifications | 1.0 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_features.py` | Automated pytest test suite and integration verifications | 4.3 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_full_integration.py` | Automated pytest test suite and integration verifications | 11.2 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_incident_107_report.pdf` | Automated pytest test suite and integration verifications | 3.7 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_micro_probe.py` | Automated pytest test suite and integration verifications | 3.8 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_monitor.py` | Automated pytest test suite and integration verifications | 3.8 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_portability_switching.py` | Automated pytest test suite and integration verifications | 5.3 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_prediction.py` | Automated pytest test suite and integration verifications | 1.9 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_rename_e2e_verification.py` | Automated pytest test suite and integration verifications | 4.9 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_reporting_and_pdf_consistency.py` | Automated pytest test suite and integration verifications | 8.1 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_windows_notification_manual.py` | Automated pytest test suite and integration verifications | 1.3 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
| `tests\test_windows_notifications.py` | Automated pytest test suite and integration verifications | 3.1 KB | **CATEGORY 1 — UPLOAD** | Automated test suites for continuous validation. |
