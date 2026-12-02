# 01 — System Overview: NEXUS

> **Audience:** a presentation-generation agent with no prior knowledge of the project.
> **Basis:** everything below comes from reading the source code in this repository (working tree of branch `x`, 2 Dec 2026), not only the READMEs. Each claim is tagged with one of these status labels:
> - **[Implemented]** — code exists and its tests pass.
> - **[Experimental]** — code exists but is optional, off by default, or never validated end-to-end.
> - **[Planned]** — mentioned in docs, not implemented.
> - **[Discrepancy]** — the docs and the code disagree.

---

## 1. Problem statement

A modern city runs on connected operational technology: traffic lights, CCTV cameras, variable-message road signs, parking sensors, and emergency-vehicle priority systems, all controlled from a central management server. These components:

- are **safety-relevant**. A traffic light with a 2-second green phase, a fake "ROAD CLOSED" sign, or a broken ambulance-priority link affects people physically.
- fail **all the time for mundane reasons**: dead batteries, network flapping, lamp failures, server overload.
- are **attack targets**: brute-forced admin logins, stolen credentials, lateral movement from a weak IoT camera, sign defacement, data exfiltration.

The hard question for an operator is not "is something abnormal?" but **"is this abnormal thing a cyberattack, a technical fault, or legitimate-but-unusual activity?"** The three need very different responses. An attack calls for investigation and containment, a fault for maintenance and recovery, and legitimate activity for no action at all. Getting this wrong either wastes response effort (false alarms) or lets an attacker keep control of street infrastructure.

## 2. What NEXUS does

NEXUS is a **smart-city cyber control and monitoring platform**, built as a set of cooperating microservices. For every incoming log record it:

1. **Ingests** raw records from city systems and from external context sources (police reports, MDA ambulance-priority requests, Waze traffic alerts). **[Implemented]**
2. **Parses and enriches** them into one normalized event format, with tags and metrics. **[Implemented]**
3. **Detects**: classifies a sliding 5-minute window of events as **`normal` / `fault` / `attack`**. It uses a hybrid of explainable rules, statistical baselines and machine learning (Random Forest plus Isolation Forest), and returns a confidence, the involved components, evidence event IDs, and a human-readable reason. **[Implemented]**
4. **Groups** related detections into incidents, so one attack does not create dozens of tickets. **[Implemented]**
5. **Investigates** attacks: attack type, entry point, affected and at-risk components and services, emergency-service impact, severity, timeline. **[Implemented, rule-based]**
6. **Recommends containment options** (isolate, shutdown, switch to fallback, restore config, reset credentials, block IP), each with a risk rating, impact assessment and a single recommendation. **Execution requires human approval.** **[Implemented]**
7. **Plans recovery**: prioritized service restoration (emergency priority first) with progress tracking. **[Implemented, advisory]**
8. **Streams everything live** over a WebSocket to a SOC (Security Operations Center) web dashboard. **[Implemented]**

A built-in **city simulator** generates realistic labeled traffic (normal activity, 5 attack scenarios, 6 fault scenarios, 8 "ambiguous but legitimate" scenarios). It also reacts to approved containment actions, so the whole loop of detect → contain → recover can be demonstrated. **[Implemented]**

## 3. Main capabilities at a glance

| Capability | Where | Status |
|---|---|---|
| Multi-source ingestion (city logs, police, MDA, Waze) | `control` `POST /ingest` → `parser` | Implemented |
| Normalization, enrichment, component resolution (incl. Hebrew keyword matching in police text) | `parser/processing/normalize.py`, `catalog.py` | Implemented |
| Streaming analytics with EWMA control charts, rate spikes, novelty detection | `parser/processing/analytics.py` | Implemented |
| Three-way detection: normal / fault / attack | `Identification/detection` | Implemented |
| Rule engines (correlation, lateral movement, faults, context, statistical anomaly) driven by YAML | `Identification/detection/rules/*.yaml` | Implemented |
| ML layer: Random Forest classifier and Isolation Forest anomaly score over 57 features, late fusion with the rules | `Identification/detection/engine/ml/` | Implemented (trained model committed to working tree) |
| Incident grouping and merging with an explainable merge log | `control/app/services/incident_grouping.py` | Implemented |
| Rule-based attack investigation and impact analysis | `investigation/` | Implemented |
| Containment option generation and ranking, approval safety | `inhibition/nexus-team2/services/contain` | Implemented |
| Optional LLM advisor (Gemini) for re-ranking containment options | `contain/ai_advisor.py` | Experimental (off by default, never tested live) |
| Recovery planning and prioritization | `inhibition/nexus-team2/services/recover` | Implemented (advisory only) |
| Live SOC dashboard (React) | `frontend/` | Implemented, under active development (see doc 06) |
| Labeled synthetic city data generator / simulator | `gen/` | Implemented |

## 4. High-level architecture

```mermaid
flowchart LR
    subgraph Sources["Data sources"]
        GEN["City simulator<br/>(gen, :8001)"]
    end

    subgraph Core["NEXUS backend"]
        CTRL["Control / Orchestrator<br/>(control, :8000)"]
        PARSE["Parser & Analytics<br/>(parser, :8002)"]
        DET["Detection Engine<br/>rules + stats + ML<br/>(detect, :8003)"]
        INV["Investigation<br/>(investigate, :8004)"]
        CON["Containment<br/>(contain, :8005)"]
        REC["Recovery<br/>(recover, :8006)"]
    end

    UI["SOC Frontend<br/>(React + Vite)"]
    OP(("Human<br/>operator"))

    GEN -- "raw records<br/>POST /ingest" --> CTRL
    CTRL -- "POST /parse" --> PARSE
    CTRL -- "POST /detect/full" --> DET
    CTRL -- "POST /investigate" --> INV
    CTRL -- "POST /contain" --> CON
    CTRL -- "POST /recover" --> REC
    CTRL -- "POST /gen/action<br/>(approved action)" --> GEN
    CTRL == "WebSocket /ws<br/>+ REST history" ==> UI
    PARSE -- "REST /analytics/*" --> UI
    OP -- "reviews & approves" --> UI
```

**Key idea:** **Control** is a hub (an orchestrator). Every other service is stateless or self-contained and is called only by Control over HTTP/JSON. The frontend talks only to Control (live state and history) and to the Parser (analytics charts).

## 5. Main system components

| Component | Folder | Port* | One-line responsibility |
|---|---|---|---|
| **Control** | `control/` | 8000 | Orchestrator: ingest, call each service in order, keep incident state, enforce human approval, broadcast over WebSocket, serve history APIs |
| **Generator (city simulator)** | `gen/` | 8001 | Simulates 6 city assets plus external sources, injects labeled attack/fault/ambiguous scenarios, applies containment actions |
| **Parser** | `parser/` | 8002 | Normalizes raw records into the standard EVENT, enriches with metrics and tags, computes streaming analytics (EWMA etc.) |
| **Detection** | `Identification/detection/` | 8003 | Classifies an event window as normal / fault / attack with confidence, evidence and explanation |
| **Investigation** | `investigation/` | 8004 | Reconstructs the attack: type, entry point, affected and at-risk components and services, severity, timeline |
| **Contain** | `inhibition/nexus-team2/services/contain` | 8005 | Generates, assesses and ranks containment options; approval-safety logic |
| **Recover** | `inhibition/nexus-team2/services/recover` | 8006 | Computes service-level recovery status, priority and next steps |
| **SOC Frontend** | `frontend/` | Vite dev server | Live monitoring, alerts, investigation, response and analytics screens |
| **Shared contracts** | `contracts/` | — | JSON examples defining the message format between services (files 01–10) |

\*Ports as wired by `scripts/dev_stack.py`, the local launcher. There is no Docker Compose file. **[Discrepancy]** The investigation service's own README, config and Dockerfile say port 8003, which collides with detection. The dev stack runs it on 8004.

## 6. The simulated city (domain model)

Six assets, defined identically in `gen/assets.json` and `control/assets.json`:

| ID | Type | Zone | Depends on | Fallback |
|---|---|---|---|---|
| `mgmt-01` | Management server | core | — | — |
| `tc-01` | Traffic light controller | A | mgmt-01 | local fixed plan |
| `cam-01` | Camera | A | mgmt-01 | none |
| `vms-01` | Smart road sign (variable message sign) | A | mgmt-01 | blank |
| `pk-01` | Parking sensor | B | — | — |
| `prio-01` | Emergency-vehicle priority | A | tc-01 | manual from dispatch |

External context sources: **police** (free-text reports, partly in Hebrew), **MDA** (Israeli EMS; ambulance priority requests), **Waze** (traffic jam alerts). The frontend map places the assets in Ashdod, Israel.

City services used in impact and recovery reasoning: `emergency_priority`, `traffic_flow`, `road_info`, `video_monitoring`, `parking`. Recovery priority follows that order (`inhibition/.../recover/policy.py:11`).

## 7. Terminology (used consistently across all documents)

| Term | Meaning |
|---|---|
| **Raw record** | What a source sends: `{source, received_at, raw}` |
| **Event** | One normalized record produced by the Parser (`event_id, time, source, component_id, event_type, actor, details` plus enrichment) |
| **Window** | The set of events in the 5 minutes before the newest event; the unit of detection |
| **Detection** | The Detection service's output for one window: `{detection_id, verdict, confidence, components, evidence, reason}` |
| **Verdict** | One of `normal`, `fault`, `attack` |
| **Incident** | A tracked case built from one or more non-normal detections; it has a phase/status |
| **Incident phase** | `detected → investigating → containing → recovering → resolved` |
| **Investigation** | The report produced for an attack incident |
| **Containment option** | A candidate action (`isolate`, `shutdown`, `switch_to_fallback`, `restore_config`, `reset_credentials`, `block_ip`) on a target component |
| **Applied action** | An approved option executed against the (simulated) city |
| **Recovery result** | Per-service status, priority, next step and overall progress |
| **Finding** (detection-internal) | One rule hit with a kind (`anomaly`, `fault`, `suspicious`, `attack_indicator`) and a weight |

## 8. Where to read next

- Architecture and APIs: `02_system_architecture.md`
- Event lifecycle end-to-end: `03_data_pipeline.md`
- Detection algorithms (the research core): `04_detection_engine.md`
- Training, evaluation, test results, caveats: `05_evaluation_and_results.md`
- SOC dashboard: `06_soc_frontend.md`
- **Presentation narrative and slide plan: `07_presentation_guide.md`**
