# ARGUS security console

## Run the frontend

Use Node 22.12 or later and the checked-in npm lockfile.

```sh
npm ci
npm run dev -- --host 0.0.0.0 --port 3000
```

Command Center includes AI Investigator. Security Intelligence, Incident Response and System start collapsed. Click a section heading or focus it and press Enter or Space to toggle its pages.

Open the root route for the live workspace. Select **Demo workspace** in the source menu, or open `/?demo=1`, to inspect a fixed synthetic snapshot. The demonstration has no access to host monitoring controls. The upper-right expand control opens Command Center Mode. Escape returns to Analyst Mode. Search supports Ctrl+K and Command+K.

## Existing-project audit

The two supplied text files have identical SHA-256 digests. The workspace contained no original application files or image references. Git requested credentials when cloning the supplied GitHub URL. Its public repository metadata endpoint returned HTTP 404. The original frontend, routes, installed libraries, backend support, tests and research artifacts could not be inventoried. The resulting implementation is an isolated React application. Integrate it in a checkout of the original project after inspecting its existing routes and services.

## Files delivered

| File | Purpose |
|---|---|
| index.html | Vite document entry |
| package.json, package-lock.json | Scripts, dependency declarations and reproducible resolution |
| tsconfig.json | Strict TypeScript compiler configuration |
| src/main.tsx | Navigation, workspace source, command palette, settings, dashboard composition and adapter lifecycle |
| src/Terrain.tsx | Decorative animated canvas contours with viewport and motion-preference handling |
| src/Glass.tsx | Shared panel, status badge and ARGUS mark |
| src/Charts.tsx | Threat Core and interactive event-count streamgraph with recorded-bin replay |
| src/modules.tsx | Security module views, event inspection, monitoring controls, incident records, topology, AI Core and exports |
| src/contracts.ts | Typed snapshot, evidence, incident and host-operation interfaces |
| src/demo.ts | Synthetic snapshot used only by the explicitly selected demonstration |
| src/style.css | Obsidian and Arctic tokens, responsive layouts, glass materials, motion and low-resource settings |
| checks/browser.mjs | Repeatable Chromium checks and screenshot capture |
| checks/theme.mjs | Regression checks for computed light/dark palettes, primary and secondary text contrast, reload and mobile navigation |
| checks/motion.mjs | Frame-to-frame checks of scanner and sphere motion and system reduced-motion handling |
| README.md | Integration handoff, dependency inventory and validation report |
| screenshots/ | Captured desktop views in both themes and the mobile layout |

All listed files are additions in the isolated frontend. No changes were made to the supplied repository, backend, model, database, setup scripts or evaluation artifacts. No Git commit or push was made.

## Dependency inventory

| Packages | Installed versions | Package license |
|---|---|---|
| react, react-dom | 19.3.1 | MIT |
| lucide-react | 1.87.0 | ISC |
| @fontsource/inter, @fontsource/jetbrains-mono | 5.3.0 | OFL-1.1 |
| vite | 8.4.1 | MIT |
| typescript | 7.0.2 | Apache-2.0 |
| @types/react, @types/react-dom | 19.3.3, 19.3.0 | MIT |
| @playwright/test | 1.65.2 | Apache-2.0 |

The charts and sphere use local SVG and CSS. No charting, WebGL, telemetry collection or socket client library is required by this isolated build.

## Backend integration handoff

The host supplies a typed `window.argusAdapter` before mounting the frontend. Implement it using existing services after verifying their routes, authentication, authorization and payload semantics. The interfaces are frontend view contracts. They do not define new REST or database contracts.

- Implement `read(signal)` using authenticated existing state and honor the abort signal. Return an ISO UTC observation timestamp and only supported optional fields. Omit unavailable metrics. Reserve zero and empty arrays for observed values.
- Implement `subscribe(update, onDisconnect)` through the existing socket owner, deliver immutable snapshots, and return a listener cleanup function. Coalesce very high-frequency updates at the adapter boundary. The console distinguishes connecting, connected, disconnected, unconfigured and stale snapshots. Its 90-second presentation freshness threshold is independent of the detector's 30-second observation window.
- Map risk score, classification and ransomware probability directly from the backend. The UI expects a 0–100 score and a probability in [0,1]. The central arc represents the supplied risk score. The remaining radial markings are instrument decoration. The four evidence readouts are separate. The frontend computes no combined risk score.
- Supply chronologically ordered half-hour event-count bins ending at the snapshot timestamp for the pulse. The available chart ranges are 6, 12 and 24 hours. Do not convert throughput, percentages or bytes into event counts. The range selector scopes the pulse. Inventory cards show snapshot totals. Live hosting must supply the counts and timestamps.
- Reuse the native directory chooser, existing start/stop services and backend-confirmed monitoring state in the optional monitor controller. Confirm method-level permissions server-side. The snapshot drives control availability. A controller acknowledgement alone does not flip the monitoring state.
- Delegate the optional PDF blob callback to the original report generator. Snapshot JSON export is implemented locally. Retain existing authentication, notification delivery, historical reporting, settings and session management when mounting these screens into the existing app.
- Incident, network, log, AI and reputation modules require verified collectors and persistence. The runbook library contains recommendation-only steps. Approval, execution and audit history require backend support. Provide actual incident evidence references, investigation results, response status and threat intelligence before enabling their respective workflows.
- The ML page cites architecture details from the supplied brief. Model version, exact feature names, evaluation metrics, confusion matrices and curves await verified project artifacts. Host health, authentication, notification, advanced endpoint analytics and historic detection/reporting integrations remain unfinished.

## Validation report

Run `npm run check` for TypeScript and `npm run build` for the production bundle. To repeat the browser checks, serve the application on port 3000 and run `npm test`. Override `BASE_URL` and `CHROMIUM_PATH` when required. The suite writes captures under dist/downloads.

| Check | Outcome |
|---|---|
| Strict TypeScript and Vite production build | Passed |
| All 15 sidebar destinations and keyboard search | Passed in headless Chromium |
| Event filters and expandable raw evidence | Passed using the labelled demonstration |
| Time range, chart legend, theme persistence, command mode | Passed |
| Reduced motion and mobile navigation | Passed at 390 × 844 with no horizontal page overflow |
| Adapter absence, rejected reads and partial stale snapshots | Passed with no fallback to sample telemetry |
| Directory selection, start/stop, subscribed state and PDF download transport | Passed against a controlled host adapter |
| Screenshots | Captured at 1440 × 1000 and 390 × 844 |
| Original frontend build and regression suite | Blocked by repository access |
| Existing authentication, filesystem observation, Watchdog, Socket.IO transport, database settings, prediction history, notification delivery and generated PDF contents | Unverified against original services |
| Model metrics and original backend file comparisons | Original artifacts unavailable for inspection |

The browser test's PDF callback returns a test blob. Its assertion verifies browser download handling. Functional and security regression testing against the original product remains necessary before deployment.

## Motion

The radar scanner completes a decorative sweep every 10 seconds in Standard mode. The demo AI subsystem is idle and its sphere has a shifting metallic reflection. Security Pulse reveals its recorded layers, event details enter on expansion, and navigation uses a short page transition. Settings supports Subtle and Reduced motion. Performance mode and system reduced-motion preferences disable these animations. Offscreen scanners and spheres pause. Run `node checks/motion.mjs` against the served build to repeat the motion checks.

The overview banner uses an original 2D contour animation. It pauses outside the viewport and in background tabs, and holds a static frame for reduced motion and performance mode. KPI reflections follow the pointer, sparklines draw on interaction, and sidebar children enter in sequence. Security Pulse smoothly advances its cursor through selected historical bins. The motion suite checks the rendered canvas, pointer position and replay cursor as well as the scanner and sphere. Inspiration included the Uiverse elements gallery and Aceternity UI card spotlight examples. No new packages were required.

The AI Investigator case selector shows the selected incident and its directly linked observations. Workspace-level AI findings appear separately.

The overview uses a draggable interactive lens from src/LiquidGlass.tsx with Motion for React, SVG backdrop displacement and keyboard positioning.
