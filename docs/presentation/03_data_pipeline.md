# 03 — Data Pipeline: Event Lifecycle from Ingestion to Final Decision

> Status labels: **[Implemented]**, **[Experimental]**, **[Planned]**, **[Discrepancy]**. File references are relative to the repository root. The main orchestration code is `control/app/services/orchestration_service.py` (abbreviated **OS** below).

---

## 1. Lifecycle overview

```mermaid
flowchart TD
    A["Raw record<br/>{source, received_at, raw}"] --> B["Control: POST /ingest<br/>schema validation (RawRecord)"]
    B --> C["Parser: POST /parse<br/>normalize + enrich → event"]
    C --> D{"Control validation<br/>source unchanged?<br/>component known?<br/>duplicate?"}
    D -- reject --> X["409 / 502"]
    D -- ok --> E["Store event (seq)<br/>WS: event, component_status"]
    E --> F["Build window<br/>[event.time − 5 min, event.time]"]
    F --> G["Detection: POST /detect/full<br/>(fallback /detect)"]
    G --> H{"Validate detection<br/>evidence in window?<br/>components known?"}
    H --> I["Store DetectionRecord + analysis<br/>WS: detection"]
    I --> J{"verdict"}
    J -- normal --> Z["stop"]
    J -- "attack / fault" --> K{"Incident grouping:<br/>merge with existing?"}
    K -- merged --> L["update incident<br/>WS: incident_update<br/>(no new investigation)"]
    K -- new --> M{"verdict"}
    M -- attack --> N["INVESTIGATING<br/>POST /investigate"]
    N --> O["CONTAINING<br/>POST /contain → options"]
    O --> P(("Human approves<br/>POST /approve"))
    P --> Q["POST /gen/action<br/>WS: action"]
    Q --> R["RECOVERING<br/>POST /recover"]
    M -- fault --> R
    R --> S{"overall == resolved?"}
    S -- yes --> T["RESOLVED"]
    S -- "no (≤3 attempts)" --> R
```

## 2. Stage 1 — Data sources and raw records **[Implemented]**

Sources and their `raw` payloads (contracts `01_raw_*`):

| `source` | `raw` format | Example content |
|---|---|---|
| `city_system` | string `"<ts> <component_id> <EVENT_TYPE> k=v ..."` | `HEALTH cpu=34 memory=51`, `LOGIN_FAILED user=admin src=185.220.101.7`, `CONFIG_CHANGE param=green_sec old=30 new=2` |
| `police` | object `{report_time, location, text}` | free-text report, possibly in Hebrew |
| `mda` | object `{ambulance_id, intersection, request, result}` | ambulance priority request |
| `waze` | object `{alert_type, street, level, reports}` | traffic jam alert |

Producers:

- **City simulator** (`gen/gen.py --send`) POSTs each record to `http://localhost:8000/ingest` in real time.
- **`scripts/replay_to_control.py`** runs the same simulator on a simulated clock and sends faster than real time.
- **Ground-truth labels are never sent.** They are written only to a separate `labels.jsonl` file. Detection is therefore blind to the ground truth.

City event types: `HEALTH, STATUS, NETWORK, LOGIN, LOGIN_FAILED, CONFIG_CHANGE, CONTENT_CHANGE, PRIVILEGE_CHANGE`. The external sources produce `POLICE_REPORT, PRIORITY_REQUEST, TRAFFIC_ALERT`.

## 3. Stage 2 — Ingestion and Control validation **[Implemented]**

`POST /ingest` accepts a `RawRecord` or a list of them. An empty batch returns 422.

`OrchestrationService.ingest()` (OS:51) runs **under an async lock**, so events are processed strictly one at a time and in arrival order:

1. Pydantic validation: `source` must be one of the 4 known sources, and `received_at` must carry a timezone.
2. Call the Parser (`POST /parse`) and validate the result as a `ParsedEvent`.
3. Reject the event if the parser **changed the source** (OS:56) or returned an **unknown component** (OS:58).
4. **De-duplicate** by `event_id` (OS:63-67).
5. Assign a monotonically increasing `seq` and broadcast `event` and `component_status` over the WebSocket.

## 4. Stage 3 — Parsing and enrichment (Parser) **[Implemented]**

Code: `parser/processing/normalize.py`, `parser/processing/catalog.py`.

1. **Decode.** Split the city-system string into timestamp, component, event type and key=value pairs, with type coercion. For police records, `report_time` becomes the event time.
2. **Resolve the component.**
   - Aliases: `tl-01→tc-01`, `sign-01→vms-01`, `park-01→pk-01`.
   - Police text is matched by **Hebrew or English keywords** (sign, traffic light, camera).
   - Waze and MDA records are matched by location: the street Herzl maps to `tc-01`.
3. **Resolve the actor.** If the actor is the component itself, the event gets the tag `local_change`.
4. **Enrich by event type.** The parser adds numeric `metrics` and semantic `tags`:

   | Event type | Example metrics | Example tags |
   |---|---|---|
   | HEALTH / STATUS | cpu, memory, uptime, battery, fps, latency, green_sec | `recent_restart`, `unsafe_green_sec` (outside 10–90 s), `unknown_plan`, `unknown_sign_message`, `firmware_changed` |
   | NETWORK | throughput, `bytes_out_external` | `unusual_flow` (not a routine flow), `uncommon_port` (not 443/554/1883/873), src/dst component lookup by IP |
   | LOGIN / LOGIN_FAILED | `success`, `external_src` | `weak_auth` / `strong_auth`, `privileged_account`, `login_from_component` |
   | CONFIG_CHANGE | old, new, delta, delta_pct | `param:*`, `unsafe_green_sec`, `unknown_plan` |
   | CONTENT_CHANGE | — | `unknown_sign_message`, `external_src` |
   | PRIVILEGE_CHANGE | `escalation` | `privilege_escalation`, `self_granted` |
   | PRIORITY_REQUEST | `granted` | `priority_denied` |

5. **Output.** The event has the contract fields `event_id, time, source, component_id, event_type, actor, details`, plus the enrichment fields `received_at, ingest_delay_sec, severity, severity_level (0–3), component_type, zone, category (telemetry | network | auth | change | external), metrics, tags`.

**Side channel: streaming analytics** (`parser/processing/analytics.py`). Every parsed event also updates:

- EWMA control charts per (component, metric);
- rate-spike counters;
- novelty sets (new external IP, new flow, new user on a component);
- a heatmap.

These analytics feed the frontend charts and the anomaly alerts. They are **not** an input to the Detection service. See `04_detection_engine.md` §7.

## 5. Stage 4 — Windowing and detection **[Implemented]**

- Control builds a **sliding window that ends at the event just ingested**: `[event.time − 5 min, event.time]` (`detection_window_minutes=5`). Detection therefore runs **once per ingested event**, on all stored events in that window.
- Control calls `POST /detect/full` (falling back to `/detect`) with `{window_start, window_end, events[]}`.
- Control validates the response: every evidence event ID must be inside the window (OS:85) and every component must be known (OS:87).
- Control stores a `DetectionRecord`, keeps the rich analysis in an LRU store (1000 retained for alerts, 300 for normal windows), and broadcasts `detection`.
- **If the verdict is `normal`, processing stops here** (OS:110).

Inside Detection (summary; details in doc 04): intake validation → rule engines → clustering → rule decision → ML (only if the window has ≥ 100 events) → late fusion → evidence and Hebrew explanation.

## 6. Stage 5 — Incident creation and grouping **[Implemented]**

Because detection runs per event over overlapping windows, one attack produces many consecutive non-normal detections. `control/app/services/incident_grouping.py` decides whether a new detection **merges into an existing incident** or **creates a new one**.

**Hard constraints.** Any one of these blocks a merge:

- the verdict differs;
- the time gap is larger than the merge window (5 min);
- the windows do not overlap;
- the external IPs are disjoint ("different attacker");
- the categories are disjoint, for example credential_attack vs. tampering;
- no component is shared;
- evidence overlap is below 0.25. The threshold rises to 0.5 for incidents that are already resolved.

**Score** for the candidates that pass:

```
score = evidence_overlap + 0.5 · component_Jaccard + 0.25·[same category] + 0.25·[same external IP] − 0.5·[incident already resolved]
```

The highest-scoring incident wins.

- Every decision, including rejections, is written to the incident's **`merge_log`** with a rationale string. This makes the grouping explainable.
- Categories are derived from the detection's ML top features and rule evidence types, for example `credential_attack, lateral_movement, exfiltration, tampering, component_failure, power, connectivity`.
- A detection that arrives after an incident is resolved increments `detections_after_resolution`. It **does not reopen** the incident.
- A merged detection triggers `incident_update` only. Investigation and containment do not run again.

A new incident gets an ID `inc-NNNNNN` and is broadcast as `incident`.

## 7. Stage 6a — Attack path: investigation → containment → approval **[Implemented]**

```mermaid
sequenceDiagram
    autonumber
    participant G as gen (city)
    participant C as control
    participant P as parser
    participant D as detect
    participant I as investigate
    participant K as contain
    participant R as recover
    participant U as SOC UI (WS)
    actor O as Operator

    G->>C: POST /ingest (raw record)
    C->>P: POST /parse
    P-->>C: event
    C-->>U: event, component_status
    C->>D: POST /detect/full (5-min window)
    D-->>C: detection {verdict: attack, confidence, evidence, reason} + analysis
    C-->>U: detection
    C->>C: incident_grouping → new incident (DETECTED)
    C-->>U: incident
    C->>C: phase → INVESTIGATING
    C->>I: POST /investigate (incident + events)
    I-->>C: investigation (attack_type, entry_point, affected, severity, timeline)
    C-->>U: incident, investigation
    C->>C: phase → CONTAINING
    C->>K: POST /contain (investigation)
    K-->>C: options[] (risk, stops_threat, impact, 1 recommended)
    C-->>U: incident, options
    O->>C: POST /approve {incident_id, option_id, approved_by}
    C->>G: POST /gen/action {action, target, mode: "approval"}
    G-->>C: {applied, new_status}
    C-->>U: component_status, action
    C->>C: phase → RECOVERING
    C->>R: POST /recover (investigation, applied_actions, component_status)
    R-->>C: {overall, progress_pct, services[]}
    C-->>U: recovery (+ incident RESOLVED when overall = resolved)
```

The order of WebSocket messages for an attack is enforced by a test: `event, component_status, detection, incident, incident, investigation, incident, options` (`control/tests/test_orchestration.py:167-176`).

**Investigation** (`investigation/app/services/`). The pipeline is:

1. `event_analyzer`: de-duplicate, sort, flag suspicious events.
2. `correlation`: networkx graph over event pairs within 300 s. Points: temporal +1, same component +2, same actor +2, actor→component +3, explicit destination +3, dependency +1. Pairs scoring ≥ 3 are linked, and chains are the connected components.
3. `attack_analyzer`: `compromised_admin_account` (login → network → config sequence), `suspicious_configuration_change`, `suspicious_network_activity` or `unknown`.
4. `dependency_analyzer`: at-risk components found via shortest paths on the asset graph.
5. `impact_analyzer`: affected / at-risk / critical services and fallbacks.
6. `emergency_analyzer`: impact on prio-01 and ambulance requests.
7. `severity_analyzer`: a weighted score with thresholds ≥ 20 critical, ≥ 8 high, ≥ 4 medium; plus a confidence formula that combines detection confidence, evidence coverage and chain completeness.
8. `timeline_builder` and `report_builder`: timeline and English summary.

If no `entry_point` is found, Control substitutes the first affected component and records `containment_entry_point_fallback`, because Contain requires an entry point.

**Containment** (`inhibition/.../contain`). The service generates candidate actions per attack category, checks that each is feasible, computes the dependency impact, assigns `stops_threat` and `risk`, and recommends **at most one** low/medium-risk option that is executable and stops the threat at least partially.

**Approval** (`OS:176`). The operator chooses an option and calls `POST /approve`. Control:

- checks that the incident is in the `containing` phase;
- reserves the action ID, so the same option cannot be approved twice (409);
- sends the action to the generator, validates the echoed fields and updates the component status.

**[Discrepancy]** This path bypasses Contain's own fingerprinted approval and dry-run API. See doc 02 §6.

**Effect on the simulated city** (`gen/mitigation.py`). This is what closes the loop: after containment, the logs themselves change.

- `isolate` and `shutdown` make the component silent. Isolating `mgmt-01` puts the traffic light on its local fixed plan and blanks the sign.
- `restore_config` resets the traffic-light timing or the sign message.
- `block_ip` and `reset_credentials` remove the attacker's access, so the remaining attack steps stop.

## 8. Stage 6b — Fault path: direct to recovery **[Implemented]**

```mermaid
sequenceDiagram
    participant C as control
    participant D as detect
    participant R as recover
    participant U as SOC UI
    D-->>C: detection {verdict: fault}
    C->>C: new incident → RECOVERING (no investigation, no containment)
    C-->>U: incident
    loop up to recovery_attempt_limit (3)
        C->>C: build minimal investigation (attack_type = "technical_fault")
        C->>R: POST /recover
        R-->>C: RecoveryResult
        C-->>U: component_status, recovery
    end
    C->>C: if overall == "resolved" → RESOLVED
```

- The recovery loop has **no delay** between attempts (OS:306). Operators can trigger another assessment with `POST /recover {incident_id}`.
- **Recover** maps component statuses to service statuses and orders the restoration with emergency priority first. Its next steps are advisory and written in Hebrew. `progress_pct` is capped at 99 until every component is `ok`.

## 9. Incident state machine

```mermaid
stateDiagram-v2
    [*] --> detected
    detected --> investigating: verdict = attack
    detected --> recovering: verdict = fault
    investigating --> containing: investigation received
    containing --> recovering: operator approved an action
    recovering --> resolved: recover.overall = resolved
    resolved --> resolved: later matching detections counted (detections_after_resolution)
```

## 10. Design properties worth highlighting

| Property | How it is achieved |
|---|---|
| **Human-in-the-loop** | No containment executes without `POST /approve`. Contain also has auto-execution disabled. |
| **Ground-truth isolation** | Labels go only to a side file and are used only for offline evaluation. |
| **Determinism** | `detection_id` is a hash of the window and event IDs. Contain's action IDs are deterministic. Seeded simulator. |
| **Defensive validation at every hop** | Contract models with `extra="forbid"`; Control re-validates the components and evidence each service returns. |
| **Explainability** | Detection `reason` and `evidence` event IDs, the incident `merge_log`, the investigation timeline, a rationale for every containment option. |
| **Closed loop** | Approved actions change the simulator's state, which changes the subsequent logs. |

## 11. Limitations of the pipeline

- **Synchronous and sequential.** One slow downstream service blocks ingestion, because `/ingest` waits for the whole chain.
- **Detection runs on every event** over a 5-minute window, which is computationally redundant. The ML layer is skipped for windows with fewer than 100 events.
- **No retries and no circuit breaker.** A failed downstream call returns 502 to the producer.
- **In-memory state** is lost on restart, and there is no authentication on Control.
