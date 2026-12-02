# 06 — SOC Frontend

> Status labels: **[Implemented]**, **[Experimental]**, **[Planned]**, **[Discrepancy]**. Paths are relative to `frontend/`.
>
> **Snapshot warning.** The frontend was being actively rewritten while this document was prepared (2 Dec 2026). The new files are untracked or uncommitted in git. The description below reflects the working tree at that moment. Re-check `src/pages/` before presenting: pages marked *placeholder* may have been completed since.

---

## 1. Stack

| Concern | Choice |
|---|---|
| Framework | **React 19.3** (function components, hooks, Context + `useReducer` store) |
| Build / dev server | **Vite 8.4** |
| Charts | **Recharts 3.11** (bar, stacked bar, line / composed, area band, scatter, brush) |
| Icons | lucide-react |
| Maps | Leaflet 1.9 + react-leaflet 5 (used only in the legacy demo, with a local OpenStreetMap GeoJSON of Ashdod) |
| Routing | custom hash router (`src/hooks/useHashRoute.js`), no routing library |
| Tests | Node's built-in `node:test` (`npm test` → `node --test "src/**/*.test.js"`): 7 reducer tests, all passing |
| UI language | **Hebrew**, right-to-left labels (`src/domain/labels.js`) |

`@mui/material` and `@emotion/*` are declared dependencies but **never imported**. **[Discrepancy, minor]** `frontend/README.md` is still the stock Vite template.

## 2. Architecture

```mermaid
flowchart LR
    subgraph Backend
        CTRL["Control :8000<br/>REST + WS /ws"]
        PARSER["Parser :8002<br/>/analytics/*"]
    end
    subgraph Vite["Vite dev proxy"]
        P1["/ctrl → :8000 (ws: true)"]
        P2["/parser → :8002"]
    end
    subgraph App["React app (SocApp)"]
        API["api/controlApi · controlSocket · parserApi · http"]
        STORE["SocDataProvider<br/>socReducer (events, detections,<br/>incidents, options, recoveries,<br/>actions, components, stats)"]
        ANOM["AnomalyProvider<br/>(parser anomalies + read state)"]
        DOMAIN["domain/ alerts · labels · status · format · time"]
        PAGES["pages/ Overview · LiveMonitor · Alerts ·<br/>Investigation · Analytics · Response · Pipeline"]
        DRAWER["EventDrawer (global)"]
    end
    CTRL --- P1 --- API
    PARSER --- P2 --- API
    API --> STORE
    API --> ANOM
    STORE --> PAGES
    ANOM --> PAGES
    DOMAIN --> PAGES
    PAGES --> DRAWER
```

- **Entry** (`src/main.jsx`): the default mode renders `SocApp`, which uses **live backend data only, with no silent fallback to mock data**. `?demo=1` lazy-loads the legacy `DemoApp`, which is fully mocked, under a sticky "DEMO" banner.
- **Shell** (`src/SocApp.jsx`):
  - side navigation with an unread-alert badge;
  - top bar with an overall **system status** computed from open incidents and component statuses;
  - a **connection indicator** that shows live, syncing, stale, Control unavailable or reconnecting, the age of the last update and a resync button;
  - a **data-gap banner**;
  - **toasts** for new incidents (shown for 20 s, at most 3);
  - a global **event drawer**.

## 3. Real-time data integration **[Implemented]**

| Mechanism | Detail |
|---|---|
| **WebSocket** | One socket to Control `/ws` (`src/api/controlSocket.js`). Exponential backoff with jitter, capped at 15 s. Incoming messages are **batched every 250 ms** into one reducer dispatch. |
| **Reducer message handling** (`src/store/socReducer.js`) | `event` (dedup by ID, ordered by `seq`, cache bounded to 5,000), `detection` (dedup, indexed by trigger event), `incident` (upsert; an older `updated_at` never overwrites a newer one; new incidents go to the alert feed), `incident_update` (patch and link the merged detection; an unknown incident creates a stub, which is then fetched), `investigation`, `options`, `recovery`, `action` (dedup), `component_status`. Unknown types are ignored. |
| **Initial load and backfill** (`SocDataProvider.sync`) | On every WS (re)connect: `/stats`, `/components` and `/incidents` in parallel, then page through `/events` and `/detections` with `after_seq` (1,000 per page). The first load fetches the last 2,000 events. If more than 5,000 were missed, a **gap** is recorded and shown instead of loading everything. |
| **Polling** | Control `/health` every 10 s, Control `/stats` every 5 s, Parser `/analytics/anomalies?limit=500` every 10 s, and on Overview Parser `/analytics/volume` + `/analytics/overview` every 5 s. Polling pauses when the tab is hidden, and keeps the last good data on error. |
| **Staleness** | A connection is marked stale after 15 s with no messages. |

This design deliberately combines **push** (WebSocket, low latency), **pull** (REST backfill with sequence numbers, so nothing is lost on reconnect) and **idempotent reducers** (de-duplication when the same item arrives over both channels). The 7 reducer tests verify exactly this.

## 4. Screens

| Route | Screen (Hebrew label) | Status | Purpose and content |
|---|---|---|---|
| `#/overview` | Situation overview (תמונת מצב) | **[Implemented]** | KPIs: system status, total events and detections, normal-verdict count, Parser anomaly total, incidents under investigation, attack and fault incident counts. Charts: **stacked bar of event volume by category** (10 s buckets, range 5 min / 15 min / 1 h / all), **verdict distribution**, **verdicts over time** (stacked bar), **events by severity** and **by component**, **anomaly trend line**. "Open alerts that need handling" list (top 5, open investigation / mark as read). **Component grid**: Control status plus the latest Parser metrics (cpu, memory, fps, latency, battery, green_sec) and the anomaly count per asset. |
| `#/live` | Live monitoring (ניטור חי) | **[Implemented]** | Real-time event table fed by the WebSocket: time, component, type, category, severity, the verdict and confidence of the detection the event triggered, and linked incidents. Filters: component, severity, type, verdict, time range, free text. Freeze/resume with a new-event counter, 100 rows per page. Clicking a row opens the **event drawer**. |
| `#/alerts` | Alert center (מרכז התראות) | **placeholder** | Alert logic exists (§5); the page currently renders "screen under construction" (המסך בבנייה). |
| `#/investigation/<incident>` | Incident investigation (חקירת אירועים) | **placeholder** | Store already holds the investigation per incident; API calls for the incident's events, detections and analysis exist but are not yet rendered. |
| `#/analytics` | Analytics (אנליטיקה) | **placeholder** | A ready **EWMA control-chart component** exists (`components/soc/charts.jsx`: value line, expected line, ±σ band, anomaly points, brush), but no page uses it yet. |
| `#/response` | Response and recovery (תגובה והתאוששות) | **placeholder** | Store holds the containment options, applied actions and recovery results. Labels exist for every action, risk level and phase. |
| `#/pipeline/<event>` | Detection pipeline (תהליך הזיהוי) | **placeholder** | Intended to show one event's path through parse → detect → incident. |

**Event drawer** **[Implemented]** (`components/soc/EventDrawer.jsx`). Calls `GET /events/{id}` and shows:

- the event fields, Parser tags and metrics, and raw details;
- the detection the event triggered: verdict, confidence, window, components, evidence and the reason text;
- a link to the full analysis when one is available, and the incidents that contain the event.

## 5. Alerts logic **[Implemented in the domain layer]**

`src/domain/alerts.js` and `src/hooks/useAlerts.js`:

- **Incident alerts.** Every incident whose verdict is `attack` (level critical) or `fault` (level warning) produces one alert. Severity comes from the investigation, defaulting to high for attack and medium for fault. Grouping happens on the backend, so the alert shows "N grouped detections".
- **Recurrence alerts.** If detections keep arriving after an incident was resolved (`detections_after_resolution > 0`), the system raises a separate warning.
- **Anomaly alerts.** These come from Parser analytics: EWMA metric spikes, rate spikes, novelty and rule tags. Severity follows the anomaly score: high ≥ 0.75, medium ≥ 0.5, otherwise low. They are de-duplicated by a composite ID.
- **Read/unread state** is kept in `localStorage`.

## 6. Response and recovery in the UI

- **Backend support exists** **[Implemented]**:
  - Control broadcasts `options` (containment options with risk, stops-threat, service impact, a single recommendation and its reason), `action` and `recovery`.
  - It exposes `POST /approve` and `POST /recover`.
- **Frontend support is partial**:
  - The store receives and keeps options, actions and recoveries.
  - **No screen renders them yet, and the frontend never calls `POST /approve` or `POST /recover`.** **[Planned / in progress]**
- Operators therefore currently approve actions through the API directly, for example with `curl` or test scripts, and not through the UI.
- The legacy demo (`?demo=1`) shows a mocked incident card with containment options (isolate `mgmt-01`, recommended, low risk; shutdown `tc-01`, high risk). It has **no approve button**.

## 7. Parser's standalone analytics dashboard **[Implemented]**

`parser/processing/dashboard.html` is served at Parser `GET /dashboard`, and is also written offline by `parser/process_dataset.py`. It is a separate, dependency-free page with hand-drawn SVG charts. It **already provides the analytics visuals** that the React Analytics page is meant to provide:

- event volume and ground-truth labels;
- security signals;
- MB sent to external IPs;
- an **EWMA metric explorer** (control chart with band);
- an anomaly heatmap (component × time);
- recent anomalies, network flows, external IPs and accounts.

Live mode polls `/analytics/charts` every 5 s. This is the best current source of analytics screenshots for a presentation.

## 8. Summary for presenters

| Claim | Safe to state? |
|---|---|
| "Real-time SOC dashboard fed by WebSocket with lossless backfill" | Yes |
| "Overview with KPIs and live charts; live event monitor with drill-down" | Yes |
| "EWMA control charts and anomaly heatmap" | Yes, in the Parser dashboard; the React component exists but is not yet on a page |
| "Operators approve containment from the UI" | **No, not yet.** The backend supports it (`POST /approve`); the UI does not call it. |
| "Investigation and response screens" | **In progress.** Data is available in the store; the pages are placeholders. |
| "Map of the city with asset status" | Only in the legacy mocked demo mode |
