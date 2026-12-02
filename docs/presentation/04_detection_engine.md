# 04 — Detection Engine: Hybrid Rule-Based, Statistical and Machine-Learning Detection

> Status labels: **[Implemented]**, **[Experimental]**, **[Planned]**, **[Discrepancy]**. Paths are relative to `Identification/detection/` unless stated otherwise. This is the research core of the project.

---

## 1. The detection task

**Input.** A window of normalized events. Control sends `[event.time − 5 min, event.time]`.

**Output.** One of three verdicts:

| Verdict | Meaning | Typical example |
|---|---|---|
| `normal` | Routine operation, including **legitimate but unusual** activity | Scheduled backup to the cloud, admin VPN+MFA login from home, planned city event |
| `fault` | Technical/operational failure, **no adversary** | Camera loses signal, parking-sensor battery drains, server overload, lamp failure |
| `attack` | Cyberattack | Brute-force then a traffic-light timing change, stolen-credential exfiltration, lateral movement from the camera, sign defacement |

Detection must also say **why**: which components, which event IDs, and a human-readable reason.

The contract response (`api/schemas.py:38-46`, `extra="forbid"`):

```json
{
  "detection_id": "det-6450852d",
  "verdict": "attack",
  "confidence": 0.95,
  "components": ["mgmt-01", "tc-01", "vms-01"],
  "evidence": ["evt-000118", "evt-000121", "evt-000123"],
  "reason": "<Hebrew explanation text>"
}
```

`POST /detect/analysis` and `POST /detect/full` also return a rich **`DetectionReport`** with these fields:

- `status` — `attack_suspected | fault_detected | needs_review | clear | no_data`
- `severity` — `low..critical`
- `summary`
- `entry_point` — marked with `certainty: "possible"`
- `affected_components`, `related_components`
- `evidence[]` — items with `type, kind, engines, description, event_ids, weight`
- `attack_sequence[]`
- `external_context[]` — roles `explanation | corroboration | impact | legitimate | info`
- `other_incidents[]`
- `engines_run`
- `analysis` — per-engine output, including `ml` and `fusion`
- `missing_information`, `reasoning`
- `recommended_next_step` — `investigation | maintenance | monitor | none | check_data_flow`

The service is **stateless**. The `detection_id` is deterministic: `det-` plus 8 hex characters of SHA-256(window start, window end, sorted event IDs) (`engine/detection_engine.py:139-143`).

## 2. Architecture of the engine

```mermaid
flowchart TD
    IN["DetectRequest<br/>{window_start, window_end, events[]}"] --> INT["Intake (services/event_intake.py)<br/>validate · normalize aliases · dedupe<br/>drop out-of-window · sort"]
    INT --> SPLIT{"event source"}
    SPLIT -- "city_system" --> ENG
    SPLIT -- "police / mda / waze" --> CTX["Context analyzer<br/>(context.yaml)"]

    subgraph ENG["Rule engines (YAML-driven)"]
        F["Fault detection<br/>faults.yaml"]
        A["Statistical anomaly<br/>anomaly.yaml + baseline_data.json"]
        L["Lateral movement<br/>lateral_movement.yaml + policy.yaml"]
        CO["Correlation<br/>correlation.yaml"]
    end

    ENG --> FIND["Findings<br/>(kind ∈ anomaly | fault | suspicious | attack_indicator, weight 0–1)"]
    CTX --> FIND
    FIND --> CL["Clustering (union-find on shared component / actor / event)"]
    CL --> DEC["Rule decision (decision.yaml)<br/>evidence grouping · noisy-OR scores"]
    DEC --> RV["Rule verdict + confidence"]

    INT --> GATE{"USE_ML and model loaded<br/>and events ≥ 100?"}
    GATE -- no --> OUT
    GATE -- yes --> FE["Feature extraction<br/>57 features (engine/ml/features.py)"]
    FE --> RF["Random Forest<br/>P(normal), P(fault), P(attack)"]
    FE --> IF["Isolation Forest<br/>anomaly percentile vs. normal training windows"]
    FE --> EXP["z-score explanation vs. normal mean/std"]
    RF --> FUS["Late fusion (engine/ml/fusion.py)"]
    IF --> FUS
    EXP --> FUS
    RV --> FUS
    FUS --> OUT["Detection (6-field contract)<br/>+ DetectionReport (evidence, reasoning)"]
```

### 2.1 Intake **[Implemented]**

`services/event_intake.py`:

- **Validation.** Required fields: `event_id`, `time`, `source`, `event_type`. `details` must be an object. Bad events are rejected **individually** and counted, so one bad event cannot fail the whole request.
- **Time handling.** ISO-8601, with `Z` accepted. A time without a timezone is assumed to be UTC and counted.
- **Alias normalization.** Generator field names are mapped to canonical names. Examples: `src→src_ip`, `bytes→bytes_sent`, `ambulance_id→vehicle_id`.
- **De-duplication.** The first copy is kept. A duplicate whose content conflicts is flagged.
- **Window filtering.** Events outside the window are dropped.
- **Unknown values.** Unknown sources, types and components are kept and counted.
- **Ordering.** Events are sorted by `(time, event_id)`.
- **Intake notes.** These appear in the final `reason`.
- **Context split.** Events from external sources (police, MDA, Waze) are treated as **context**, not as detector input.

### 2.2 Findings model

Every rule hit produces a **finding** with a `kind`, a `weight` in [0, 1], event IDs and components. The kinds are ranked (`engine/models.py:15-23`):

`attack_indicator (3) > suspicious (2) > fault (1) > anomaly (0)`

A key design principle is that **statistical anomalies alone never produce an `attack` verdict**. An anomaly can only support other evidence.

## 3. Rule-based detection **[Implemented]**

All thresholds and weights live in 7 YAML files under `rules/`. `services/rule_loader.py` validates them at startup: required fields, valid kinds, weights between 0 and 1, unique IDs, and sequence references. A broken rule file stops the service from starting. Tests show that changing a threshold in YAML changes the behavior **without code changes** (`tests/test_thresholds.py`).

### 3.1 Policy (`rules/policy.yaml`)

- Sensitive components: `mgmt-01, tc-01, prio-01`.
- Privileged event types: `CONFIG_CHANGE, CONTENT_CHANGE`.
- Admin ports: `22, 23, 3389, 5900, 502`.
- External sources: `waze, police, mda`.
- **Authorization** means the actor is a component the target depends on (`services/component_graph.py:71-78`).

### 3.2 Correlation rules (`rules/correlation.yaml`, `engine/correlation_engine.py`)

| Rule | Logic | Kind / weight |
|---|---|---|
| `brute_force` | ≥ 5 `LOGIN_FAILED` for the same (component, user) within 300 s | suspicious 0.40 |
| `login_after_failures` | brute_force → successful `LOGIN` on the same component (and same user) within 600 s | attack_indicator 0.60 |
| `communication_after_suspicious_login` | → `NETWORK` from that component within 600 s | attack_indicator 0.50 |
| `privileged_action_after_suspicious_login` | → `CONFIG_CHANGE` / `CONTENT_CHANGE` within 600 s | attack_indicator 0.70 |
| `actor_multi_component_changes` | same actor changes ≥ 2 components within 300 s | suspicious 0.35 |
| `privilege_change` | `CONFIG_CHANGE` on `user_role, privilege_level, admin_users, permissions, sudoers` | suspicious 0.45 |
| `multiple_anomalies` | ≥ 3 distinct anomaly categories on one component within 300 s | suspicious 0.30 |
| `compromise_then_lateral` | suspicious login → any lateral-movement finding within 600 s | attack_indicator 0.65 |

The engine supports these rule types: `single`, `threshold`, `sequence`, `aggregation`, `finding_threshold` and `finding_sequence` (rules over other rules' findings).

### 3.3 Lateral movement (`rules/lateral_movement.yaml`, `engine/lateral_movement.py`)

| Check | Threshold | Kind / weight |
|---|---|---|
| New destination (not a known dependency or link) | — | suspicious 0.25 (+0.10 if it crosses zones) |
| Unauthorized access to a sensitive component | — | attack_indicator 0.55 |
| Repeated denied access | ≥ 3 within 300 s | attack_indicator 0.50 |
| Fan-out | ≥ 4 distinct destinations within 120 s | suspicious 0.45 |
| Port scan | ≥ 10 distinct ports to one destination within 60 s | attack_indicator 0.70 |
| Lateral chain A→B→C | ≥ 2 hops, ≤ 300 s gap, at least one suspicious hop | attack_indicator 0.60 |

### 3.4 Fault detection (`rules/faults.yaml`, `engine/fault_detection.py`)

- Component down (`down, offline, not_responding, unreachable`): 0.60.
- Degraded: 0.30.
- Low battery (< 15 %): 0.50.
- Invalid data: 0.30.
- Error burst (≥ 3 within 300 s): 0.40.
- Repeated identical error (≥ 2): 0.35.
- Silence: no report for `expected_interval × silence_factor`; 0.50. **Disabled in practice** (`assume_periodic_reporting: false`).
- Unresponsive (≥ 3 timeouts within 300 s): 0.45.
- **Shared dependency**: ≥ 2 children failing together with a failed parent; 0.60.
- **Failure after an unauthorized change** (within 600 s): 0.60. This is the only fault-engine check that produces an **attack_indicator**. It captures "the device broke *because* someone tampered with it".

### 3.5 Context (`rules/context.yaml`, `engine/context_analyzer.py`)

External reports are used to **explain, corroborate or measure the impact** of what the city systems show. They never trigger detection on their own:

- **explanation** — maintenance or road work. Multiplies soft suspicion by 0.5.
- **corroboration** — a police report or keyword match that supports a finding. Weight 0.35, counted **only if an attack indicator already exists**.
- **impact** — `TRAFFIC_ALERT`, `POLICE_REPORT` (for example, a jam caused by a manipulated traffic light).
- **legitimate** — a granted MDA priority request is **never** counted as evidence.

## 4. Rule decision process (`engine/decision_engine.py`, `rules/decision.yaml`) **[Implemented]**

1. **Clustering.** Non-fault findings are grouped with union-find when they share a component, an actor or an event. A fault joins a suspicious cluster only if it is on the same component and occurred at the same time or later.
2. **Evidence grouping.** Findings that share a trigger event, or share a category on the same component, form **one independent evidence group**. This prevents double counting. A group's weight is the maximum weight of its findings.
3. **Attack score** (noisy-OR):

   ```
   attack_score = 1 − Π (1 − w_g)    over independent attack_indicator + suspicious groups
                                      (+ corroboration weights, only if an attack_indicator exists)
   ```

4. **Verdict rules:**
   - **attack** if there is at least 1 attack_indicator group **and** either:
     - ≥ 2 independent groups and score ≥ 0.6, or
     - one strong indicator with weight ≥ 0.8.

     Confidence = clip(score, 0.05, 0.99).
   - else **fault** if any fault groups exist. Confidence = clip(0.5 + 0.5 · noisy-OR(fault weights), 0.05, 0.99).
   - else **normal**. Suspicion = noisy-OR(all groups), halved if an explanation context exists.
     - Confidence = clip(0.95 − suspicion − min(0.03 · missing_checks, 0.2), 0.5, 0.95).
     - Status is `needs_review` if suspicion ≥ 0.2, otherwise `clear`.
   - An empty window gives `no_data` with confidence 0.5 ("no events ≠ proof all is well").
5. **Primary cluster.** Ranked attack > fault > normal, then by score. Other clusters are reported as `other_incidents`.
6. **Severity is separate from confidence:**
   - attack: `critical` if ≥ 2 sensitive components, or a sensitive component with external impact; otherwise `high` if a sensitive component is involved; otherwise `medium`.
   - fault: `high` for a shared dependency; `medium` if a sensitive component is involved; otherwise `low`.
7. **Entry point.** The earliest finding in a set of entry-point categories (suspicious login, brute force, unauthorized access, new destination, port scan, fan-out, lateral chain), always marked `certainty: "possible"`.

## 5. Machine-learning layer (`engine/ml/`) **[Implemented]**

### 5.1 Feature extraction (`engine/ml/features.py`)

The engine extracts **57 numeric features per window** in a fixed order, computed from the same parsed events the rules see:

| Group | # | Features |
|---|---|---|
| Authentication | 12 | `login_failed, login_success, max_failed_per_ip, failed_external, success_external, success_after_failures, success_external_no_mfa, weak_auth_success, login_from_component, distinct_failed_users, account_locked, privilege_escalation` |
| Network | 13 | `net_events, net_failed, net_timeout, net_denied_reset, log_external_bytes, log_max_external_flow, external_flows, distinct_external_dst, max_ports_per_src, max_dst_per_src, unusual_flows, uncommon_port_flows, timeout_ratio` |
| Changes | 9 | `config_changes, content_changes, unsafe_green_change, unknown_plan_change, unknown_sign_change, local_change, change_external_src, change_by_external_user, change_by_admin` |
| Telemetry | 15 | `status_degraded, status_down, status_error, error_codes, max_error_count, max_cpu, max_memory, min_fps, log_max_latency, min_battery, recovery_reasons, benign_reasons, heartbeat_unknown_message, heartbeat_unsafe_green, components_with_problems` |
| External context | 5 | `max_waze_level, waze_heavy, police_reports, police_sign, priority_denied` |
| General | 3 | `events, warnings, errors_critical` |

The features encode **domain knowledge**. Examples:

- the safe green-phase range (10–90 s);
- the known sign messages and traffic-light plans;
- 7 routine flows such as `(tc-01 → mgmt-01 : 443)`;
- common ports 443, 554, 1883, 873;
- "benign reasons" such as `backup_job` and `software_update`, which help separate legitimate maintenance from attacks;
- "recovery reasons" such as `battery_replaced`.

Each feature also records **which event IDs and components contributed to it**. This is how ML output is turned into concrete evidence.

### 5.2 Random Forest classifier

`RandomForestClassifier` from scikit-learn (`tools/train_ml.py:95-96`), configured with:

- `n_estimators=300`, `min_samples_leaf=2`
- `class_weight="balanced_subsample"`, `random_state=0`
- defaults: Gini criterion, `max_features="sqrt"`, unlimited depth

It outputs the probabilities `P(normal), P(fault), P(attack)`. The ML verdict is the class with the highest probability.

### 5.3 Isolation Forest anomaly score

- `IsolationForest(n_estimators=300, contamination="auto", random_state=0)`, **fitted only on normal windows** (2,775 training windows).
- At inference the raw `score_samples` value is converted into a **percentile against the normal training windows**: `anomaly_score = 1 − rank / N`. 0.6 means "more anomalous than about 60 % of normal windows".
- **Role:** it is unsupervised novelty evidence that is **reported in the explanation** (and stored in the report). It does **not** directly vote in the fusion formula. Only the Random Forest probabilities enter the fusion rules (`engine/ml/fusion.py`). Mean anomaly score on the test set: normal 0.60, fault 0.931, attack 0.93. It therefore separates *abnormal from normal* well, but cannot by itself tell *fault from attack*. That is precisely the motivation for the supervised classifier.

### 5.4 Explanation of ML decisions

For each feature, the engine computes `z = (value − normal_mean) / normal_std`:

- `normal_std` is floored at 0.25.
- The sign is flipped for `min_fps` and `min_battery`, where low values are bad.
- A feature counts as an explanation if `z ≥ 2` **and** it has contributing events. Its weight is `feature_importance × min(z, 10)`, and the top 12 are kept.
- Evidence comes from the top 6 explanatory features that are relevant to the predicted verdict (`EVIDENCE_FEATURES[verdict]`), with up to 8 event IDs each.

### 5.5 Gating and fallback

- ML runs only if **`DETECT_USE_ML != "0"`**, the model file `models/nexus_ml.joblib` loads, and the window has **≥ 100 events** (`DETECT_ML_MIN_EVENTS`).
- Otherwise the service runs **rules only**, and `analysis.ml` records why ML was skipped.
- A feature-list mismatch with the saved model raises "retrain".
- Consequence: the 16-event demo request in `data/sample_events.json` is decided by **rules alone**.

## 6. Hybrid decision: late fusion (`engine/ml/fusion.py`) **[Implemented]**

Let `p_rules` be the rule confidence, `p_ml` the RF probability vector, and `θ = 0.6` (`DETECT_ML_OVERRIDE`).

| Case | Final verdict | Final confidence | Evidence and components |
|---|---|---|---|
| Rules and ML **agree** | the shared verdict | `1 − (1 − p_rules)(1 − p_ml[v])` (noisy-OR, so agreement **raises** confidence) | union of both (unless the verdict is normal) |
| **Disagree**, ML confident (max prob ≥ θ) | **ML verdict** | `p_ml · (1 − 0.3 · p_rules · [rules said non-normal])` (penalized by the rules' opposition) | ML-derived (falls back to the rule evidence); cleared if ML says normal |
| **Disagree**, ML not confident | **rule verdict** | `p_rules · (1 − 0.5 · (1 − p_ml[rules verdict]))` | rule evidence |

- Final confidence is clamped to [0.05, 0.99] and rounded to 2 decimals.
- When ML overrides the rules, the report's status, affected components and next step are rewritten. An ML override to `normal` becomes `needs_review`, not `clear`, which is conservative.
- `analysis.fusion` records `rules_verdict`, `final_verdict` and `final_confidence`.
- The `reason` string starts with the fusion case (for example "the rules and the model agree" or "the model decided; the rules said X"). It continues with the RF probabilities, the Isolation Forest score, the top 4 features with their z-scores, and the full rule explanation.

**Why late fusion?**

- Rules give **precise, explainable, attack-chain-aware evidence** and work on tiny windows. They are brittle against variation: 50.7 % accuracy alone on the test set (see doc 05).
- The ML model generalizes across scenario variations and is very accurate on this synthetic data, but it is less inherently explainable.
- Fusion keeps the rules' explanation and lets a confident model correct them. Each side's confidence is adjusted by how much the other agrees.

## 7. Statistical anomaly detection

There are **two** separate statistical mechanisms. Keep them distinct in the presentation.

### 7.1 Baseline z-score / ratio detector (inside Detection) **[Implemented]**

`engine/anomaly_detection.py`, `services/baseline_manager.py`, `rules/anomaly.yaml`, `data/baseline_data.json`:

- **Per-component, per-window rates:** bytes per minute, logins per minute, distinct destinations, errors per minute, and others.
- **Test** (one-sided, high values only):
  - if the value is below `min_absolute`, it is not checked;
  - if the baseline has ≥ 10 samples and std > 0: `z = (x − μ)/σ`, anomalous if `z ≥ 3`;
  - otherwise, if μ > 0: `ratio = x/μ`, anomalous if `ratio ≥ 3`.
- **Checks:**
  - traffic volume (0.30), login frequency (0.25), destination count (0.20), error rate (0.20);
  - report-rate spike (0.15);
  - sensor value out of range (0.20), config value out of range (0.30; for example green_sec outside [10, 120]);
  - new port (0.15), off-hours activity (0.20), rare command (0.20).
- **Baseline learning:** `python -m services.baseline_manager learn <windows.json> <out.json>` records the mean, population std and n per metric, plus known event types, links, ports and parameters, active hours, and expected report intervals. The current `baseline_data.json` was **learned from 116 normal windows** (`_meta.windows = 116`).
- Every result is of kind **`anomaly`** and therefore **cannot produce an attack verdict on its own**.

### 7.2 EWMA control charts (inside the Parser analytics, not inside Detection) **[Implemented]**

`parser/processing/analytics.py:57-83`. This is a classic Statistical Process Control approach applied to streaming telemetry:

- **EWMA mean and variance** per (component, metric), with `α = 0.2` and a **warm-up of 10 samples**.
- `σ = max(√var, 1.0, 0.05·|mean|)` (a floor that avoids hair-trigger alarms on flat signals).
- **Alarm if |z| ≥ 4** in the metric's direction (up, down or both). 11 tracked metrics, for example cpu, memory, latency, fps, battery, green_sec.
- **Robustness:** an extreme value (|z| ≥ 6) is learned at α/4, so a single outlier does not drag the baseline.
- **Rate spikes:** EWMA over per-bucket counters (`α = 0.1`, warm-up 30, Poisson-style floor, value ≥ 3); for example a burst of failed logins.
- **Novelty:** new external IP, new network flow, new user on a component. Flows and users have a 5-minute warm-up.
- **Rule tags** with fixed scores: privilege escalation 0.9, unknown sign message 0.8, unsafe green 0.8, unknown plan 0.7, login from a component 0.7, weak auth 0.6.
- Each chart point carries `{t, v, expected, upper, lower, anomaly, event_id}`, which is exactly what a control-chart visualization needs.

**Important:** EWMA anomalies feed the **analytics endpoints, the SOC charts and anomaly alerts**. They are **not** inputs to the normal/fault/attack verdict.

## 8. How the system separates normal, fault and attack

| Signal | Points to |
|---|---|
| Authentication anomalies (failures then success, external source without MFA, default or weak passwords, privilege escalation) | attack |
| Changes to safety parameters (green phase outside the safe range, unknown plan or sign message), especially by an external or unauthorized actor | attack |
| Unusual flows, uncommon ports, port scans, fan-out, lateral chains, large external transfers | attack |
| Status down/degraded, error codes, timeouts, low battery, overload **without** an actor or configuration change | fault |
| Several children failing together with their parent (shared dependency) | fault (high severity) |
| A device failing shortly after an unauthorized change | attack (`failure_after_unauthorized_change`) |
| Benign reasons (backup, software update, planned restart), MFA/VPN logins, approved plans and messages, maintenance context | normal (legitimate-but-unusual) |
| Police / Waze reports | context only: corroboration or impact, never a trigger |

The generator deliberately includes **8 ambiguous normal scenarios** that look suspicious: a forgotten password with several failures, a large backup to the cloud, a camera that reconnects briefly, an admin login from home, a planned city event with timing changes, and software-update restarts. They exist to measure **false-positive resistance**.

## 9. Evidence and explainability (summary)

| Output | Content |
|---|---|
| `evidence` (contract) | event IDs from the primary cluster and corroboration, plus ML evidence events when fusion uses them |
| `reason` (contract) | Hebrew text: fusion case → ML probabilities, IF score, top features (z) → rule decision, entry point, corroboration, legitimate context that was *not* counted, other incidents, intake notes, missing data |
| `DetectionReport.evidence[]` | typed items with engine, kind, weight, description and event IDs |
| `attack_sequence[]` | the ordered steps of the attack chain |
| `external_context[]` | each external report with its role |
| `missing_information` | checks that could not run, which lower confidence for `normal` |
| `analysis.ml.top_features` | feature, value, normal mean, z, importance, weight |

**No external LLM is used in detection.** The only LLM hook in the system is the optional, disabled-by-default Gemini advisor in Contain.

## 10. Known limitations and assumptions

1. **Trained and tested only on synthetic data** from the in-repo generator (the detection README states this too). Real-world generalization is unproven.
2. **Domain constants are hard-coded** in the features: safe ranges, routine flows, known messages and plans. They mirror the generator's world.
3. The **100-event ML gate** means small windows (including the demo sample) use the rules alone.
4. The baseline detector is **one-sided** (high values only). Silence detection is disabled because heartbeat behavior is unconfirmed (`rules/faults.yaml:17-19`).
5. `MAINTENANCE` / `ROAD_WORK` context event types are **not in the shared contract** and are pending agreement with the parser team (`rules/context.yaml:9`). **[Planned]**
6. The entry point is always labeled "possible". The final attribution is left to Investigation.
7. **[Discrepancy]** `docs/BUILD_GUIDE.md` and the `anomaly_detection.py` docstring argue against using heavy ML, and say the baseline is manual (n=0). Both predate the ML layer and the learned baseline. The README lists 3 endpoints and omits `/detect/full`. The `model.py` docstring cites literature (Breiman 2001, Liu et al. 2008, SWaT/WADI studies); these citations are not validated by anything in the repository.
