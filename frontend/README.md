# RansomGuard AI Frontend

This directory is the standalone React/Vite frontend from the AI Ransomware project. It includes the connected monitoring shell, Overview, Monitor, Detection, ML Engine, History, Settings, and Login routes, the explicit demo-mode state machine, reusable instrument components, mock services, and local copies of the generated brand assets.

## Add it to the project

Copy this directory to the project as `frontend/`. Do not merge only `App.tsx`; keep `src/`, `public/`, `index.html`, `package.json`, `vite.config.ts`, `tsconfig.json`, and the lockfile together. Keep the existing backend and ML directories separate from the frontend.

Install and run the frontend from its own directory:

```bash
cd frontend
printf 'VITE_API_BASE_URL=http://localhost:5000/api\n' > .env.local
pnpm install
pnpm dev
```

The default API base is `http://localhost:5000/api`. Set `VITE_API_BASE_URL` in `.env.local` when the Flask backend runs elsewhere. The frontend currently remains mock-driven for the monitoring pages so the visual experience works immediately; replace the implementations in `src/services/monitoringApi.js`, `src/services/predictionApi.js`, and `src/services/reportApi.js` with calls to the backend contracts described in the integration guide from the referenced AI Ransomware task.

## Build and verify

```bash
pnpm check
pnpm build
pnpm preview
```

The browser must communicate with the Python backend through the API service layer. It must not read telemetry files, load model files, or import code from `ml_model/` directly. Keep demo mode visibly labeled and use it only as a presentation/development feature.

## First backend wiring targets

The intended service boundaries are `GET /api/monitoring/state`, `GET /api/monitoring/events?limit=50`, `GET /api/monitoring/locations`, `GET /api/monitoring/metrics`, `GET /api/predictions/latest`, and the report/auth endpoints. Start by replacing mock monitoring state and latest prediction data, then add loading and error states before enabling live polling.
