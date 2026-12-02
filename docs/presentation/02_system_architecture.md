# 02 — System Architecture

> Status labels: **[Implemented]**, **[Experimental]**, **[Planned]**, **[Discrepancy]** (defined in `01_system_overview.md`). File references are relative to the repository root.

---

## 1. Architectural style

- **Microservices over HTTP/JSON.** Each service is a Python **FastAPI** app run with **uvicorn**. The frontend is **React 19 + Vite**.
- **Hub-and-spoke orchestration.** **Control** is the only service that calls the others. The downstream services never call each other, and most of them are **stateless per request** (detection, investigation, recover). Contain keeps per-incident option state.
- **Contract-first.** `contracts/` holds JSON examples 01–10 that define every message between services. Control enforces them with Pydantic models using `extra="forbid"` (`control/app/models/contracts.py`).
- **In-memory state.** Control keeps all incidents, events and detections in memory, guarded by a lock (`control/app/state/orchestration_state.py`). There is no database and no message broker. `pika` (RabbitMQ) is listed in `control/requirements.txt` but never imported. **[Discrepancy, minor]**
- **Local launcher.** `scripts/dev_stack.py` starts all services as subprocesses, with logs in `.dev_logs/`. There is no Docker Compose. Only `investigation/` has a Dockerfile.

```mermaid
flowchart TB
    subgraph Sim["Simulation layer"]
        GEN["gen :8001<br/>Simulator + CityState<br/>scenarios + mitigation"]
        REPLAY["scripts/replay_to_control.py<br/>(fast replay, simulated clock)"]
    end

    subgraph Orchestration["Orchestration layer"]
        CTRL["control :8000<br/>OrchestrationService<br/>OrchestrationState (in-memory)<br/>incident_grouping<br/>ConnectionManager (WS)"]
    end

    subgraph Analysis["Analysis services (called only by control)"]
        PARSE["parser :8002<br/>normalize + enrich<br/>streaming analytics (EWMA)"]
        DET["detect :8003<br/>rules / stats / RF + IF<br/>late fusion"]
        INV["investigate :8004<br/>correlation graph<br/>impact + severity"]
        CON["contain :8005<br/>candidates / impact / risk<br/>ranking (+ optional AI)"]
        REC["recover :8006<br/>service status + priority"]
    end

    subgraph Presentation["Presentation layer"]
        FE["SOC frontend (React/Vite)<br/>proxy /ctrl → :8000, /parser → :8002"]
        DASH["parser /dashboard<br/>(standalone HTML charts)"]
    end

    GEN -->|POST /ingest| CTRL
    REPLAY -->|POST /ingest| CTRL
    CTRL -->|POST /parse| PARSE
    CTRL -->|POST /detect/full<br/>fallback /detect| DET
    CTRL -->|POST /investigate| INV
    CTRL -->|POST /contain| CON
    CTRL -->|POST /recover| REC
    CTRL -->|POST /gen/action| GEN
    CTRL -->|WS /ws + REST| FE
    PARSE -->|GET /analytics/*| FE
    PARSE --> DASH
```

## 2. Services and responsibilities

### 2.1 Control (`control/`, port 8000) — orchestrator **[Implemented]**

- FastAPI app "Control and Monitoring API" v0.1.0 (`control/app/main.py:21`).
- **Responsibilities:**
  - Ingest raw records and validate them against the contracts.
  - Call the parser, then detection, over a **5-minute sliding window** (`detection_window_minutes=5`, `control/app/config.py:18`).
  - Validate every downstream response: known components, evidence inside the window, source unchanged.
  - Create or merge incidents (`incident_grouping.py`).
  - Drive the incident state machine.
  - Call investigation and contain (for attacks) or recover (for faults).
  - **Enforce human approval** before any action executes.
  - Broadcast every step to the UI over the WebSocket.
  - Expose paginated history APIs.
- **Downstream client behavior** (`control/app/clients/`):
  - One `httpx.AsyncClient` per call, with a shared timeout (`service_timeout_seconds`, default 5 s; `dev_stack.py` sets 15 s).
  - **No retries.** Any HTTP error becomes `ServiceIntegrationError`, which the API returns as **502**.
  - The detect client tries `POST /detect/full` and falls back to `/detect` on 404/405.

### 2.2 Parser (`parser/`, port 8002) — normalization and analytics **[Implemented]**

- FastAPI "NEXUS Processing" v2.0.0.
- Turns each raw record into one enriched **event**:
  - resolves components, including aliases, IP lookups and Hebrew/English keyword matching on police text;
  - attaches `metrics` (numeric) and `tags` (semantic flags such as `weak_auth`, `unsafe_green_sec`, `unusual_flow`).
- Maintains **streaming analytics**: EWMA control charts per (component, metric), rate-spike detection, novelty detection (new external IP, new flow, new user on a component), and a time × component heatmap.
- Serves the analytics as REST endpoints and as a self-contained HTML dashboard.

### 2.3 Detection (`Identification/detection/`, port 8003) — classification **[Implemented]**

- FastAPI "NEXUS Detection" v1.0.0. **Stateless**: one request in, one verdict out, with a deterministic `detection_id`.
- Pipeline: intake validation → rule engines (faults, statistical anomaly, lateral movement, correlation, context) → clustering → rule decision (noisy-OR) → optional ML (Random Forest + Isolation Forest) → **late fusion** → evidence and explanation.
- Full detail in `04_detection_engine.md`.

### 2.4 Investigation (`investigation/`, port 8004 in the dev stack) — attack reconstruction **[Implemented, rule-based]**

- Analyzes the incident's events: flags suspicious events, builds a **correlation graph** with `networkx` (temporal, component, actor and dependency links), and extracts attack chains.
- Classifies `attack_type` as `compromised_admin_account`, `suspicious_configuration_change`, `suspicious_network_activity` or `unknown`.
- Infers the `entry_point`, propagates impact over the asset dependency graph, evaluates emergency-service impact (prio-01 / ambulance requests), and computes severity and confidence scores.
- Builds a timeline and an English summary.
- **No ML and no MITRE ATT&CK mapping.**
- **[Discrepancy]** Its README, config and Dockerfile say port 8003, which conflicts with detection. `dev_stack.py` uses 8004.

### 2.5 Contain (`inhibition/nexus-team2/services/contain`, port 8005) — response options **[Implemented]**

- Classifies the attack category from keywords: account_compromise, malware, dos, config_tampering or unknown.
- Generates feasible candidate actions for the entry point and affected components.
- Computes dependency impact (DFS over the asset graph), `stops_threat` (none/partial/full), `risk` (low/medium/high), and **at most one recommended option**. The reason text is in Hebrew.
- **Safety design:**
  - Auto-execution is disabled.
  - `block_ip` is never executable, because the action contract has no IP field.
  - "full" threat stop is impossible by default (`full_stop_model_approved=False`).
  - Approvals are bound to an option fingerprint, so a stale approval is rejected.
  - Action IDs are deterministic and nothing is re-sent.
  - Dry-run mode (`GEN_DRY_RUN=1` in the dev stack) keeps state in SQLite.
- **[Experimental]** An optional Gemini LLM advisor may re-rank and explain options. It is disabled unless `NEXUS_AI_ENABLED=1` and an API key are set, its output is validated, and it falls back to the rules on any failure.

### 2.6 Recover (`inhibition/nexus-team2/services/recover`, port 8006) — recovery planning **[Implemented, advisory]**

- Stateless.
- Maps component statuses to service statuses: each service takes the worst status of its components, and `isolated` counts as down.
- Orders services by a topological sort with priority `emergency_priority → traffic_flow → road_info → video_monitoring → parking`.
- Writes next-step text in Hebrew and computes `progress_pct`: the mean of component scores (ok 1, degraded 0.5, down/isolated 0), capped at 99 until all components are ok, at which point `overall="resolved"`.
- **It never executes actions.**

### 2.7 Generator / city simulator (`gen/`, port 8001) **[Implemented]**

- Simulates the 6 assets with background normal activity, and injects attack, fault and ambiguous scenarios with ground-truth labels. Labels are written only to `labels.jsonl` and never to the event stream.
- Sends records to Control (`POST /ingest`) or writes an offline dataset.
- Exposes `POST /gen/action`, which applies containment actions to the simulated city state. After isolation, for example, the component goes silent and dependents switch to fallback.

### 2.8 SOC Frontend (`frontend/`) — see `06_soc_frontend.md`

- Talks to Control through the Vite proxy prefix `/ctrl` (REST + WebSocket) and to the Parser through `/parser` (analytics REST).

## 3. Communication patterns

| From → To | Protocol | Pattern | Notes |
|---|---|---|---|
| gen / replay → control | HTTP POST `/ingest` | push, one record or a batch | gen timeout 2 s, errors printed and ignored |
| control → parser/detect/investigate/contain/recover | HTTP POST | **synchronous request/response, sequential** | `/ingest` waits for the entire downstream chain before returning |
| control → gen | HTTP POST `/gen/action` | after human approval | see discrepancy below |
| control → frontend | **WebSocket `/ws`** | server push of `UIMessage` envelopes | snapshot of component statuses on connect |
| frontend → control | HTTP GET (history/state), polling `/stats` and `/health` | pull, plus backfill on WS reconnect | paginated with `after_seq`. Control also exposes `POST /approve` and `POST /recover` for operators, but **the current frontend does not call them yet** (see doc 06) |
| frontend → parser | HTTP GET `/analytics/*` | polling (5–10 s) | |

### WebSocket message envelope **[Implemented]**

```json
{ "type": "<message type>", "incident_id": "inc-000001 | null", "time": "<ISO8601>", "data": { ... }, "seq": 123 }
```

The message types (`control/app/models/contracts.py:260-271`) are:

| `type` | When it is sent | `data` |
|---|---|---|
| `event` | every parsed event | the event (has `seq`) |
| `component_status` | on WS connect (snapshot) and after events or actions | `{component_id, status}` |
| `detection` | every detection, including `normal` | the detection, plus `trigger_event_id, window_start, window_end, analysis_available` (has `seq`) |
| `incident` | a new incident, and every phase change | the `ManagedIncident` |
| `incident_update` | a detection merged into an existing incident | the merge info (has `seq`) |
| `investigation` | investigation finished | the investigation report |
| `options` | containment options ready | `ContainmentOptions` |
| `action` | an approved action was executed | `AppliedAction` |
| `recovery` | each recovery assessment | `RecoveryResult` |

## 4. API reference (most important interfaces)

### 4.1 Control (port 8000)

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | `{"service":"ctrl","status":"ok"}` |
| POST | `/ingest` | `RawRecord` or a list of them; runs the full pipeline |
| POST | `/approve` | `ActionApproval {incident_id, option_id, approved_by}` → `AppliedAction`; 409 if the incident is not in `containing` or the option was already approved |
| POST | `/recover` | `{incident_id}`; retry the recovery assessment |
| GET | `/incidents` | list, with filters `status, verdict, updated_since, offset, limit`, and an `X-Total-Count` header |
| GET | `/incidents/{id}` | `ManagedIncident` |
| GET | `/incidents/{id}/events` · `/detections` · `/options` · `/recovery` · `/actions` | incident drill-down |
| GET | `/events?after_seq&since&until&component_id&event_type&severity&limit` | paginated event history `{items:[{seq,event}], next_after_seq, has_more, latest_seq}` |
| GET | `/events/{event_id}` | event plus its detection and incident IDs |
| GET | `/detections`, `/detections/{id}`, `/detections/{id}/analysis` | detection history and the full detection report (incl. ML) |
| GET | `/components` | assets plus current status |
| GET | `/stats` | counters by severity, component, type, category, verdict and status |
| WS | `/ws` | live stream |

A legacy `/api/v1/*` API (events, incidents, approvals, a second WS) still exists. It runs on a separate `StateManager` and is **not connected to the orchestration flow**. **[Discrepancy, legacy code]**

### 4.2 Parser (port 8002)

| Method | Path | Purpose |
|---|---|---|
| POST | `/parse` | one raw record → enriched event (400 on `ParseError`) |
| POST | `/parse/batch` | `{events, errors}` |
| GET | `/analytics/overview` · `/volume` · `/security` · `/metrics` · `/metrics/{metric}` · `/anomalies` · `/heatmap` · `/network` · `/charts` | streaming analytics |
| POST | `/analytics/reset` | clear analytics state |
| GET | `/dashboard` | standalone HTML dashboard |
| GET | `/health` | health |

### 4.3 Detection (port 8003)

| Method | Path | Response |
|---|---|---|
| POST | `/detect` | `Detection` (the 6-field contract) |
| POST | `/detect/analysis` | `DetectionReport` (rich report) |
| POST | `/detect/full` | `{detection, analysis}` from one engine run (used by Control) |
| GET | `/health` | health |

Request: `{window_start, window_end, events[]}`. A bad window returns 422. **[Discrepancy]** The detection README and `docs/BUILD_GUIDE.md` list only 3 endpoints and omit `/detect/full`.

### 4.4 Investigation, Contain, Recover, Generator

| Service | Method | Path | Purpose |
|---|---|---|---|
| investigate | POST | `/investigate` | `InvestigationRequest {incident_id, status, created_at, detection, events}` → `InvestigationReport` |
| contain | POST | `/contain` | `Investigation` → `{incident_id, options[]}` |
| contain | POST | `/contain/finding` | accepts interim findings. **Never called by Control.** |
| contain | GET/POST | `/contain/{id}/options/{opt}/version`, `/contain/approve` | token-protected demo approval API (dry-run only). **Not used by Control.** |
| recover | POST | `/recover` | `RecoverRequest {incident_id, investigation, applied_actions, component_status}` → `RecoveryResult` |
| gen | POST | `/gen/action` | `{action_id, incident_id, option_id, action, target, mode}` → `{action_id, applied, target, new_status}` |
| all | GET | `/health` | `{service, status}` |

## 5. Shared data contracts (`contracts/`)

| File | Contract | Key fields |
|---|---|---|
| `01_raw_*` | raw record per source | `source, received_at, raw` (string for city_system, object for police/mda/waze) |
| `02_event` | normalized event | `event_id, time, source, component_id, event_type, actor, details` |
| `03_approve` | operator approval | `incident_id, option_id, approved_by` |
| `03_ui_envelope`, `03_ui_component_status` | WS envelope | `type, incident_id, time, data` |
| `04_detect_request` | detection input | `window_start, window_end, events[]` |
| `04_detection` | detection output | `detection_id, verdict, confidence, components, evidence, reason` |
| `05_incident` | incident | `incident_id, status, created_at, detection, events` |
| `06_finding` | interim finding | `incident_id, finding_id, component_id, finding, is_final` |
| `06_investigation` | investigation | `incident_id, attack_type, entry_point, affected_components, affected_services, severity, timeline[], summary` |
| `07_options` | containment options | `option_id, action, target, stops_threat, service_impact, risk, recommended, reason` |
| `08_action`, `08_action_result` | execution | `action_id, …, mode` / `applied, target, new_status` |
| `09_recover_request`, `09_recovery` | recovery | `overall, progress_pct, services[{service,status,priority,next_step}]` |
| `10_health` | health | `service, status` |

Control's `ParsedEvent` adds optional enrichment fields (`severity, severity_level, component_type, zone, category, metrics, tags, …`). Its `Investigation` adds optional fields (`confidence, at_risk_*, critical_services, emergency_impact, dependency_impact, evidence, limitations`). Its `ManagedIncident` adds grouping fields (`detection_ids, detection_count, components, categories, external_ips, merge_log, …`).

## 6. Architectural findings and discrepancies

1. **Approval path bypasses Contain's safety layer. [Discrepancy]** Control's `POST /approve` sends the action **directly to the generator** (`control/app/services/orchestration_service.py:208`). It does not use Contain's fingerprinted, dry-run-aware approval API. As a result, `GEN_DRY_RUN=1` on Contain does not prevent Control from executing actions. Control has its own safeguards: the status must be `containing`, and the same option cannot be approved twice.
2. **Contract drift between Control and Contain/Recover.** Contain/Recover require `entry_point: str`. Control works around this by substituting the first affected component and recording the substitution (`containment_entry_point_fallback`). Control's `Finding` model lacks the `finding` field that Contain requires, and `/contain/finding` is never called.
3. **Synchronous pipeline.** `/ingest` blocks until parse → detect → (investigate → contain | recover) completes. This is simple and deterministic, but it limits throughput. A message broker was apparently considered (`pika` dependency) but not implemented. **[Planned / not implemented]**
4. **Single process, in-memory state, no authentication** on Control (stated in the Control README). This is acceptable for a demo and a limitation for production.
