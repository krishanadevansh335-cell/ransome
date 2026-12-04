# AI-Ransomware Project Agent Rules

## Current task

Integrate the existing Manus-generated React/Vite frontend with a safe Flask demo backend. The purpose is to make the application flow work while the ML model and monitoring implementation are still under development.

## Repository boundaries

- `frontend/`: React/Vite frontend. It may call the backend only through HTTP API service files.
- `backend/`: Flask application, demo provider, API routes, validation, and later runtime adapters.
- `ml_model/`: ML datasets, training scripts, evaluation scripts, model artifacts, and future inference code.
- `monitoring/`: Monitoring and telemetry implementation.
- `database/`: Database schemas and persistence code.
- `tests/`: Automated tests.

## Absolute protection for ML files

Do not edit, rename, delete, move, import, retrain, evaluate, or reformat anything under `ml_model/` during this task. Do not edit model artifacts, training scripts, datasets, feature-selection code, evaluation code, or feature ordering. The ML area must remain intact.

Do not call ML training scripts from Flask. Do not load a real model artifact during the demo-backend stage. The demo backend must use a separate `backend/demo_data.py` provider.

## Safety restrictions

Do not download, create, execute, encrypt, delete, rename, or modify real user files. Do not execute ransomware samples. Do not terminate processes. Do not run VSSAdmin or similar destructive/security-changing commands. Do not disable antivirus, Windows Defender, firewall, logging, or other protections. Do not change system security settings.

Do not use real credentials, private keys, API keys, tokens, or personal information. Do not commit `.env` or `.env.local` files. Do not expose raw telemetry files, model files, or local filesystem paths to the browser.

## Required development method

1. Inspect before editing.
2. Produce an implementation plan before code changes.
3. Ask for approval before destructive or unrelated changes.
4. Keep the frontend as a complete application; do not merge only one file.
5. Keep demo data visibly marked with `demo: true` and `source: "demo"`.
6. Use stable backend response contracts so demo providers can later be replaced by real monitoring and ML inference.
7. Run frontend checks, backend tests, API smoke tests, and local browser verification.
8. Produce a final walkthrough listing changed files, tests, limitations, and next steps.

## Frontend

The frontend is already installed in `frontend/` and uses its own `package.json` and `pnpm-lock.yaml`. Do not replace its package manifest with the old frontend manifest. Use the package manager indicated by its lockfile.

The normal frontend API base URL must come from:

`VITE_API_BASE_URL`

Use this local default:

`http://127.0.0.1:5000/api`

## Required demo API endpoints

- `GET /api/health`
- `GET /api/monitoring/state`
- `GET /api/monitoring/events?limit=50`
- `GET /api/monitoring/metrics`
- `GET /api/monitoring/locations`
- `GET /api/predictions/latest`
- `GET /api/reports`
- `GET /api/reports/<report_id>`
- `POST /api/auth/login`
- `GET /api/auth/me`
- `POST /api/auth/logout`

Every demo response must clearly identify itself with:

```json
{
  "source": "demo",
  "demo": true
}
```
