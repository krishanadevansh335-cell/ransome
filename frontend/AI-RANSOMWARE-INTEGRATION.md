# Integrating the Manus Frontend into the Complete AI-Ransomware Project

## Executive decision

Use the frontend created in the attached **Frontend** chat as the new application UI. Do not merge it into the old JavaScript components one file at a time, and do not place any frontend code inside `ml_model/`. The current frontend is a React/Vite TypeScript-style application with client-side routes, a dashboard shell, monitoring pages, prediction pages, history, settings, and a mock service layer. The existing Python backend should become the only bridge between that UI, the monitoring pipeline, the database, and runtime ML inference.

The frontend from the attached chat is currently **presentation-ready but mock-driven**. Its `App.tsx` contains a demonstration state machine, `Dashboard.tsx` imports mock arrays directly, `monitoringApi.js` returns mock events and locations, and `predictionApi.js` returns a hard-coded prediction. Integration therefore means replacing those mock data sources with calls to the Python API, not changing the visual components unnecessarily.

## Target project boundary

Keep the project divided into four responsibilities:

| Area | Responsibility | Must not do |
|---|---|---|
| `frontend/` | Render the dashboard, monitoring views, detection history, reports, settings, and login screens. Call the backend through API clients. | Read model files, access telemetry files directly, or execute Python. |
| `backend/` | Authenticate users, expose REST endpoints, coordinate monitoring, call runtime inference, persist results, and return sanitized JSON. | Train models or expose filesystem/model paths to the browser. |
| `ml_model/` | Keep datasets, feature engineering, trained model files, model evaluation, and runtime inference code. | Contain UI code or receive direct browser requests. |
| `database/` | Store users, telemetry summaries, predictions, incidents, and reports. | Store secrets or unvalidated arbitrary browser payloads. |

The existing repository already follows this general separation. The main change is that the new Manus frontend will replace the old empty `frontend/` shell, while `backend/` will be filled in around the existing monitoring and prediction modules.

## Step 1: Back up the current project

Run these commands from PowerShell at the repository root before replacing the frontend:

```powershell
Rename-Item frontend frontend_old
New-Item -ItemType Directory frontend
```

Do not delete `frontend_old` until the new UI builds successfully. Also create a Git commit or a separate zip backup if the repository is already under version control.

## Step 2: Copy the Manus frontend as a complete frontend application

The safest method is to copy the generated frontend project as a complete unit. Copy its project-level files and source tree into the new `frontend/` directory:

```text
frontend/
├── package.json
├── package-lock.json or pnpm-lock.yaml or bun.lock
├── index.html
├── vite.config.*
├── tsconfig*.json
├── tailwind.config.*       # if present
├── postcss.config.*        # if present
├── public/
└── src/
    ├── App.tsx
    ├── components/
    ├── contexts/
    ├── data/
    ├── pages/
    ├── services/
    ├── styles or index.css
    └── main entry file
```

Do not mix the old JavaScript shell's `package.json` and lockfile with the new frontend's lockfile. Use the package manifest generated for the Manus frontend. If only individual files are available, copy all generated source files first and then recreate the missing project configuration from the generated project's final build setup.

The attached frontend uses components and imports that require its own dependency set, including React, `wouter`, `framer-motion`, `lucide-react`, and the generated UI dependencies. Run the package manager that matches the frontend's lockfile. For npm, the normal sequence is:

```powershell
cd frontend
npm install
npm run build
```

Resolve frontend build errors before starting backend integration. Typical errors at this stage indicate a missing generated file, an incorrect `@/` path alias, or a missing dependency—not a backend problem.

## Step 3: Make the frontend API base URL configurable

The generated shared API helper currently points to:

```text
http://localhost:5000/api
```

Replace the hard-coded value with an environment-based value. The resulting helper should follow this pattern:

```js
export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || "http://localhost:5000/api";

export async function request(path, options = {}) {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  if (!response.ok) {
    const message = await response.text();
    throw new Error(message || `API request failed: ${response.status}`);
  }

  return response.status === 204 ? null : response.json();
}
```

Create `frontend/.env.local` for local development:

```env
VITE_API_BASE_URL=http://localhost:5000/api
```

Do not commit `.env.local`, API keys, passwords, session secrets, or model credentials.

## Step 4: Replace mock services with backend services

The generated frontend already has the correct conceptual service boundaries. Keep those boundaries and replace their mock implementations.

| Frontend service | Replace mock behavior with | Backend endpoint |
|---|---|---|
| `services/monitoringApi.*` | Fetch current security state, event stream, locations, and behavior metrics. | `GET /api/monitoring/state`, `/events`, `/locations`, `/metrics` |
| `services/predictionApi.*` | Fetch the latest runtime inference result. | `GET /api/predictions/latest` |
| `services/reportApi.*` | Fetch incident history and detailed reports. | `GET /api/reports`, `GET /api/reports/{id}` |
| Authentication service | Login, registration, logout, and current-user requests. | `/api/auth/login`, `/register`, `/logout`, `/me` |

A first real service implementation can look like this:

```js
import { request } from "./api";

export function getMonitoringState() {
  return request("/monitoring/state");
}

export function getLiveEvents(limit = 50) {
  return request(`/monitoring/events?limit=${limit}`);
}

export function getMonitoredLocations() {
  return request("/monitoring/locations");
}

export function getBehaviorMetrics() {
  return request("/monitoring/metrics");
}
```

The UI should display loading and error states rather than silently falling back to fake ransomware events. A demo mode may remain as an explicit presentation feature, but it must be visibly labeled **Demo** and must never be treated as real security telemetry.

## Step 5: Build the Python backend around explicit API contracts

Start with a small, stable REST API. The backend route files already provide a useful division:

| File | Initial responsibility |
|---|---|
| `backend/app.py` | Create the Flask application, register routes, configure CORS, and expose `/api/health`. |
| `backend/routes/auth_routes.py` | Login, registration, logout, and current-user identity. |
| `backend/routes/monitor_routes.py` | Monitoring state, recent events, metrics, locations, and start/stop controls if required. |
| `backend/routes/prediction_routes.py` | Latest prediction and inference requests. |
| `backend/routes/report_routes.py` | Incident history and detailed reports. |
| `backend/predict.py` | Call the runtime inference adapter in `ml_model/`; do not train a model here. |
| `backend/monitor.py` | Coordinate access to the active monitoring/telemetry pipeline. |
| `backend/database.py` | Database connection and persistence helpers. |

Define the response shapes before connecting the UI. A suitable first contract is:

### `GET /api/health`

```json
{
  "status": "ok",
  "service": "ransomware-backend",
  "monitoring": "ready",
  "model": "loaded"
}
```

### `GET /api/monitoring/state`

```json
{
  "host": "ENDPOINT-01",
  "status": "secure",
  "risk_score": 12,
  "confidence": 98.7,
  "stage": 0,
  "window_started_at": "2026-08-14T10:42:31.201Z",
  "last_updated_at": "2026-08-14T10:42:37.512Z"
}
```

### `GET /api/monitoring/events?limit=50`

```json
{
  "events": [
    {
      "timestamp": "2026-08-14T10:42:31.201Z",
      "type": "MODIFY",
      "file": "invoice.docx",
      "path": "C:\\Users\\Demo\\Documents\\invoice.docx",
      "risk": "safe"
    }
  ]
}
```

### `GET /api/predictions/latest`

```json
{
  "classification": "SAFE",
  "confidence": 98.7,
  "risk_score": 12,
  "model": "runtime-model-name",
  "version": "model-version",
  "inference_ms": 18,
  "created_at": "2026-08-14T10:42:37.512Z"
}
```

The exact model name, version, and score semantics should come from the separate ML-training work. This chat should consume those outputs, not redesign the training pipeline.

## Step 6: Connect runtime telemetry to inference through the backend

The browser must never call `ml_model/train_model.py`, load a `.joblib` file, or read JSONL telemetry directly. The runtime flow should be:

```text
Filesystem/process monitors
        ↓
Unified telemetry record
        ↓
Backend validates the feature schema
        ↓
Runtime ML inference adapter
        ↓
Prediction + rule evidence
        ↓
Database/report persistence
        ↓
Frontend API response
```

The backend should call a narrow inference function such as:

```python
def predict_from_telemetry(unified_record: dict) -> dict:
    """Validate runtime telemetry, build the inference vector, and return a sanitized result."""
    ...
```

If the current ML code only has scripts such as `predict_test.py`, create a small runtime adapter in the ML area or backend that imports the model-loading and prediction functions. Do not import the training script from a Flask request handler, and do not retrain the model when a dashboard page loads.

The inference adapter should validate that the expected feature count and ordering are present before prediction. It should also preserve the evidence fields needed by the complete project, including Layer 2 behavioral features, Layer 6A process/VSS signals, Layer 6B honeypot signals, and the unified telemetry timestamp.

## Step 7: Update the dashboard without destroying the generated design

The generated dashboard is currently composed from demo state and mock arrays. Modify it in this order:

1. Keep the visual components such as `SecurityState`, `ThreatState`, `LiveEventStream`, `BehaviorProfile`, `MLInference`, `LocationActivity`, and `DetectionTimeline`.
2. Add a dashboard data hook that fetches monitoring state, events, locations, metrics, and the latest prediction.
3. Pass the fetched values into those components.
4. Remove direct imports of `baseEvents`, `locations`, and `behaviorMetrics` from the production dashboard path.
5. Keep `DemoProvider` only for an explicit demo button or a local development fallback.
6. Make the threat banner depend on the backend's current classification and risk state, not on the synthetic `demoPhases` timer.

Use polling initially—approximately every 5–10 seconds—for the dashboard. Add server-sent events or WebSockets later only if the project requires lower-latency streaming. Polling is simpler to validate while the backend contracts and telemetry persistence are still being established.

## Step 8: Configure local development

Run the backend and frontend separately during development:

```powershell
# Terminal 1: backend
cd C:\Users\aharnish\downloads\ransomware-detection
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
python -m backend.app
```

The backend should listen on port `5000` and expose `/api/health`.

```powershell
# Terminal 2: frontend
cd C:\Users\aharnish\downloads\ransomware-detection\frontend
npm install
npm run dev
```

The frontend will normally run on a Vite development port such as `5173`. Its `VITE_API_BASE_URL` should point to `http://localhost:5000/api`.

Because the frontend and backend use different local origins, configure backend CORS narrowly for the frontend development origin. Do not use a wildcard origin once authentication or sensitive telemetry is enabled.

## Recommended implementation order

| Milestone | Deliverable | Acceptance test |
|---|---|---|
| 1 | Manus frontend copied into `frontend/` | `npm run build` succeeds and all routes render. |
| 2 | Backend skeleton | `/api/health` returns JSON and the frontend can call it. |
| 3 | Real monitoring state | Dashboard displays backend state instead of `demoPhases`. |
| 4 | Real events and metrics | Live event stream and behavior panels display telemetry from the monitoring pipeline. |
| 5 | Runtime prediction | ML inference result appears through `/api/predictions/latest`. |
| 6 | History and reports | History page loads persisted incidents and report details. |
| 7 | Authentication and settings | Protected routes and user settings work without exposing secrets. |
| 8 | End-to-end validation | Tests cover API responses, inference errors, unavailable monitors, and frontend loading/error states. |

## Important boundaries

Do not connect the frontend directly to `ml_model/`. Do not use the mock arrays as real detections. Do not expose `.joblib` files or raw telemetry paths through HTTP. Do not place Flask route logic inside React components. Do not merge the generated TypeScript frontend by blindly copying only `App.tsx`; its contexts, pages, components, styles, assets, route dependencies, and build configuration must remain together.

The immediate next implementation step is to copy the complete generated frontend project into `frontend/`, make it build independently, and then create the backend `/api/health` and `/api/monitoring/state` endpoints. Once those two endpoints work, we can replace the dashboard's mock data incrementally without losing the generated UI.

## Source context used

This guide is based on the attached Frontend chat's generated source structure and the existing repository tree supplied in this conversation. The Frontend chat explicitly used mock services as the starting point and identified connecting those services to the Flask/Watchdog backend as the next integration step.

---

**Prepared for the complete AI-ransomware project.** ML training remains in the separate ML chat; this integration plan addresses only the frontend, backend, runtime telemetry, and runtime inference boundary.
