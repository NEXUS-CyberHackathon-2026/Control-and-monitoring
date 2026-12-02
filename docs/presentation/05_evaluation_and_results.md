# 05 — Evaluation and Results

> **Rule for this document:** every number here was either read from a file in the repository or produced by running the test suites on 2 Dec 2026. Sources are cited. No other numbers should be presented.
>
> Primary source of model metrics: `Identification/detection/models/nexus_ml.metrics.json`, written by `Identification/detection/tools/train_ml.py`. The same metrics are also stored in the model bundle `models/nexus_ml.joblib` under `meta`.

---

## 1. Dataset: synthetic, labeled smart-city telemetry

### 1.1 Data source **[Implemented]**

There is no public or real-world dataset. All data comes from the project's **city simulator** (`gen/`), which models 6 assets and 3 external context sources (see doc 01). It produces:

- **Background normal activity:** health and status heartbeats, routine network flows, operator logins (including occasional typos), authorized configuration changes, routine ambulance requests, police and Waze reports.
- **Scenarios** injected at random. Per-second start probabilities by default: attack 0.002, fault 0.004, ambiguous 0.005 (`gen/generator_config.py`).

| Class | Scenarios (`gen/*_scenarios.py`) |
|---|---|
| **attack** (5) | `demo_sign_and_signal_takeover` (brute force → admin login → green_sec=2 + "ROAD_CLOSED" sign → jams); `brute_force_privilege_escalation` (→ privilege change → unsafe timing → exfiltration); `stolen_credentials_exfiltration` (clean foreign login → 20–300 MB transfers); `camera_lateral_movement` (default password on camera → port scan → SSH to mgmt → flash_yellow plan); `road_sign_defacement` (fake sign messages) |
| **fault** (6) | `camera_connection_loss`, `management_server_overload`, `traffic_light_hardware_failure`, `parking_battery_drain`, `road_sign_network_flapping`, `demo_parking_battery_drain` |
| **ambiguous, labeled normal** (8) | `forgotten_password`, `scheduled_backup` (incl. cloud upload), `camera_brief_reconnect`, `remote_admin_login` (VPN + MFA from home), `planned_city_event`, `software_update_restart` × 3 components |

Design choices that matter for evaluation validity:

- **Labels are separated from data.** Labels are written only to `labels.jsonl`, and the event stream itself never contains them (verified by a generator test).
- **Severity comes from content, never from the label** (`gen/event_generators.py:3`). A model therefore cannot shortcut via a severity field.
- **Fault scenarios never include actors or configuration changes** (verified by tests).
- **Ambiguous scenarios are designed to look suspicious** (verified by tests). They measure false-positive resistance.

### 1.2 From events to labeled windows (`tools/ml_dataset.py`) **[Implemented]**

Pipeline: generator `Simulator` → **the real parser** `normalize()` → **the real detection intake** `prepare()`. This is the same path events take in production.

- **Window:** 5 minutes, sliding every `step_seconds` = **10 s**, starting from the first full window.
- **Window label:** `attack` if the window contains **any** attack-labeled event; otherwise `fault` if it contains any fault-labeled event; otherwise `normal`.
- **Profiles:** different scenario mixes, used to balance the classes:

  | Profile | Probabilities |
  |---|---|
  | `default` | as above |
  | `sparse` | attack 0.0007, fault 0.0015, ambiguous 0.003 |
  | `normal_only` | ambiguous 0.006 |
  | `faults_only` | fault 0.006, ambiguous 0.004 |
  | `attacks_only` | attack 0.003, ambiguous 0.004 |

### 1.3 Train / test split (by simulation seed) **[Implemented]**

From `nexus_ml.metrics.json`:

| | Simulation runs (seed, profile) | Minutes per run | Windows |
|---|---|---|---|
| **Train** | seeds 1–4 × {default, sparse}; 5, 6 normal_only; 7, 8 faults_only; 9, 10 attacks_only (14 runs) | 120 | **9,662** (attack 3,903 · fault 2,984 · normal 2,775) |
| **Test** | 101 default, 102 sparse, 103 faults_only, 104 attacks_only, 105 normal_only (5 runs) | 120 | **3,452** |

The split is **by seed**, so test windows come from entirely separate simulation runs. No test window overlaps any training window in time or events.

## 2. Training methodology (`tools/train_ml.py`) **[Implemented]**

1. Build the train and test windows (as above). Extract **57 features** per window.
2. Fit `RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample", random_state=0)` on all training windows.
3. Fit `IsolationForest(n_estimators=300, contamination="auto", random_state=0)` on the **normal** training windows only.
4. Store the per-feature normal mean and std (std floored at 0.25), used for z-score explanations. Also store the sorted Isolation Forest scores of the normal windows, used for percentile anomaly scores.
5. Evaluate on the test seeds in three configurations:
   - **`ml_only`**: Random Forest verdict on **every** test window (3,452).
   - **`rules_only`**: the full rule engine with ML disabled, on **every 3rd** test window (`--rules-every 3`): 1,151 windows.
   - **`hybrid`**: rules + ML late fusion, i.e. exactly what `/detect` runs, on the **same every-3rd subset** (1,151 windows).
6. Metrics are computed by hand: confusion matrix, accuracy, per-class precision / recall / F1, and macro-F1.

**Command:** `python tools/train_ml.py` (flags `--minutes 120 --step 10 --rules-every 3 --quick --out`). No other training runs or hyperparameter searches are recorded in the repository.

## 3. Results

### 3.1 Summary

| Configuration | Test windows | Accuracy | Macro-F1 |
|---|---|---|---|
| Rules only | 1,151 | **0.5074** | 0.485 |
| Random Forest only | 3,452 | **0.9907** | 0.9907 |
| **Hybrid (rules + ML, production path)** | 1,151 | **0.9800** | 0.9803 |

### 3.2 Per-class metrics

| Configuration | Class | Precision | Recall | F1 | n |
|---|---|---|---|---|---|
| ML only | normal | 0.986 | 1.000 | 0.993 | 1,066 |
| | fault | 0.997 | 0.980 | 0.989 | 1,126 |
| | attack | 0.989 | 0.992 | 0.990 | 1,260 |
| Rules only | normal | 0.510 | 0.277 | 0.359 | 354 |
| | fault | 0.503 | 0.774 | 0.610 | 376 |
| | attack | 0.512 | 0.463 | 0.486 | 421 |
| **Hybrid** | normal | 0.989 | 0.994 | 0.992 | 354 |
| | fault | 0.981 | 0.960 | 0.970 | 376 |
| | attack | 0.972 | 0.986 | 0.979 | 421 |

### 3.3 Confusion matrices (rows = true label, columns = predicted)

**Hybrid (1,151 windows)**

| true \ pred | normal | fault | attack |
|---|---|---|---|
| normal | **352** | 2 | 0 |
| fault | 3 | **361** | 12 |
| attack | 1 | 5 | **415** |

**Rules only (same 1,151 windows)**

| true \ pred | normal | fault | attack |
|---|---|---|---|
| normal | **98** | 143 | 113 |
| fault | 12 | **291** | 73 |
| attack | 82 | 144 | **195** |

**ML only (3,452 windows)**

| true \ pred | normal | fault | attack |
|---|---|---|---|
| normal | **1,066** | 0 | 0 |
| fault | 8 | **1,104** | 14 |
| attack | 7 | 3 | **1,250** |

### 3.4 Isolation Forest: mean anomaly percentile by true label (test set)

| normal | fault | attack |
|---|---|---|
| 0.600 | 0.931 | 0.930 |

Interpretation: the unsupervised model clearly separates **abnormal** windows from normal ones, but gives faults and attacks almost the same score. It **cannot by itself tell a fault from an attack**. This is the motivation for the supervised classifier and the rules.

### 3.5 Top Random Forest feature importances (top 15, from the metrics file)

| Feature | Importance | | Feature | Importance |
|---|---|---|---|---|
| `success_external_no_mfa` | 0.0953 | | `failed_external` | 0.0294 |
| `components_with_problems` | 0.0931 | | `max_ports_per_src` | 0.0275 |
| `status_degraded` | 0.0788 | | `timeout_ratio` | 0.0246 |
| `heartbeat_unknown_message` | 0.0774 | | `net_timeout` | 0.0245 |
| `uncommon_port_flows` | 0.0702 | | `waze_heavy` | 0.0231 |
| `events` | 0.0488 | | `net_failed` | 0.0223 |
| `warnings` | 0.0353 | | | |
| `heartbeat_unsafe_green` | 0.0315 | | | |
| `max_waze_level` | 0.0295 | | | |

The top features are domain-meaningful:

- **Attack signals:** external login without MFA, unknown sign message, uncommon ports, unsafe green timing, port fan-out.
- **Fault signals:** degraded status, multiple components with problems, timeouts.
- **Impact signals:** Waze jam level.

### 3.6 What the results show, and what they do not

**They show:**

- On held-out simulation seeds, the hybrid detector classifies 5-minute windows into normal / fault / attack with 98 % accuracy. Its macro-F1 of 0.98 means it is balanced across classes.
- Adding ML to the rules **raises accuracy from 50.7 % to 98.0 % on the identical 1,151-window subset**. This is the cleanest comparison in the data.
- The hybrid misclassifies **0 of 354 normal windows as attack**, and flags only 2 as fault. Every test profile has ambiguous-but-legitimate scenarios enabled. How many of these normal windows actually contain an ambiguous scenario is not recorded in the metrics file.
- The main remaining error is **12 fault windows called attack** (fault → attack).

**They do not show:**

- **Real-world performance.** Train and test come from the same simulator, scenario templates, asset set and constants. Only the random seed differs. This measures generalization *across random variations of known scenarios*, not to unseen attack types, real devices or real noise.
- **That hybrid is better than ML only.** The two were measured on **different subsets** (3,452 vs. 1,151 windows). The 0.9907 vs. 0.9800 difference is not a controlled comparison. A fair statement is that both are around 98–99 % on this data.
- **Incident-level or time-to-detect performance.** The metrics are per window. There is no measurement of detection latency, incident-level precision/recall, or how quickly an attack is first flagged after it begins.
- **Statistical confidence.** There is a single training run and a single random state. No confidence intervals or cross-validation are reported.

## 4. Potential sources of evaluation bias (for the limitations slide)

1. **Same generator for training and testing**, so the scenario distribution is identical. This is likely optimistic.
2. **Heavily overlapping windows.** 5-minute windows every 10 s mean neighboring windows share about 97 % of their events. The *effective* number of independent samples is much smaller than 3,452, and errors are correlated.
3. **Coarse window labeling.** A window is labeled `attack` if it contains *any* attack event, including a single trailing step. Some "errors" may be ambiguous by construction. The reverse also holds: some easy windows inflate accuracy.
4. **Feature design informed by the generator.** Hand-crafted features use the same constants as the simulator: the safe green range, known sign messages and plans, routine flows, benign reason strings. A real city would need these to be re-derived.
5. **Class balancing via profiles.** The class mix (attack 40 %, fault 31 %, normal 29 % of training windows) is far from a realistic base rate, where almost all windows are normal. Precision at realistic base rates would be lower.
6. **The rules were evaluated as written**, not tuned to this dataset. The confusion matrix shows they over-flag normal windows (143 normal→fault, 113 normal→attack) and miss many attacks. *Hypothesis, not verified:* the rule thresholds were designed and unit-tested on small hand-crafted windows, so they may not transfer to dense 5-minute simulator windows. The low rules-only score should not be read as a ceiling for rule-based detection.
7. **ML gate.** In production, windows with fewer than 100 events skip ML. The window-level metrics above assume ML runs.

## 5. Automated test suites (executed 2 Dec 2026)

All suites were run locally with the project virtualenv (`pytest -q -p no:cacheprovider`) and Node's built-in test runner for the frontend.

| Suite | Location | Tests | Result | What it covers |
|---|---|---|---|---|
| Detection | `Identification/detection/tests` | **104** | 104 passed | intake, every rule engine, decision engine, thresholds from YAML, API contract, integration, determinism, ML features + fusion + **trained-model check on an unseen seed (777) requiring ≥ 85 % per class** |
| Control | `control/tests` | **24** | 24 passed | orchestration order for attack/fault/normal, approval idempotency, incident grouping and merge rules, history pagination, retention, `/detect/full` fallback |
| Investigation | `investigation/tests` | **53** | 53 passed | analyzers, correlation, dependencies, emergency impact, severity, timeline, report, HTTP, edge cases |
| Contain + Recover | `inhibition/nexus-team2/tests` | **234** | 234 passed | candidate generation, graph impact, risk, ranking, approval safety (fingerprints, replay), persistence, AI-advisor validation, recovery logic and safety |
| Parser | `parser/test_parser.py` | **16** | 16 passed | all 4 sources in both formats, error cases, EWMA spike and band, state tags, rate spikes, HTTP endpoints, parity with generator output |
| Generator | `gen/test_generator.py` | **116** | 116 passed | label correctness per scenario across 5 seeds, ambiguous scenarios look suspicious, faults have no config changes, labels never in the stream, mitigation stops attacks, determinism, 100k-event dataset, cross-service validation against Control's and the Parser's models |
| Frontend store | `frontend/src/store/socReducer.test.js` | **7** | 7 passed | WS/REST de-duplication, ordering, stale incident versions, merges, bounded cache |
| **Total** | | **554** | **554 passed, 0 failed** | |

Notes:

- Tests replace downstream services with fakes, for example Control's `FakeParser` and `FakeDetector`. There is **no automated end-to-end test** that runs all seven services together. The closest are `scripts/dev_stack.py` plus `scripts/replay_to_control.py`, which are manual.
- **[Discrepancy]** Stale test counts in READMEs:
  - `Identification/detection/docs/BUILD_GUIDE.md` says 86 tests (actual: 104).
  - `inhibition/nexus-team2/README.md` says 230 and 216 (actual: 234 collected).

## 6. Other verifiable data points

- The detection baseline (`data/baseline_data.json`) was learned from **116** normal windows.
- The model bundle `models/nexus_ml.joblib` is 4,522,484 bytes.
- The demo request `data/sample_events.json` has 16 events. It is therefore decided by the rules alone, below the 100-event ML gate. Its documented output (`docs/demo_output.json`: `det-6450852d`, attack, confidence 0.95) predates the ML layer.
- The generator test suite produces 40,000-event and 100,000-event datasets with unique IDs and sorted timestamps.

## 7. Missing evaluation (recommended future work)

- A controlled hybrid vs. ML-only vs. rules-only comparison on the **same** windows.
- **Leave-one-scenario-out** testing, to measure detection of *unseen* attack types.
- Incident-level metrics: time to first detection, incidents per real attack, merge accuracy of the incident-grouping logic.
- Base-rate-realistic evaluation (mostly normal traffic) and false alarms per hour.
- Evaluation on real or public ICS/IoT datasets.
- An ablation study of feature groups, and calibration of confidence values.
