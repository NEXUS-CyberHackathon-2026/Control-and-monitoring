# 07 — Presentation Guide (for the presentation-generation agent)

> **Read this first.** This document gives the story, the key messages, a slide-by-slide plan, and the rules for what may and may not be claimed. Technical detail lives in documents 01–06; each slide below says which one to consult. All numbers in this guide are copied from `05_evaluation_and_results.md`. Do not introduce numbers from anywhere else.

---

## Part A — The narrative

### A1. The problem

Cities now run critical services on networked devices: traffic lights, CCTV, road signs, parking sensors and **emergency-vehicle priority systems**, all managed from a central server. Two kinds of trouble constantly hit these systems:

- **Technical faults:** dead batteries, lamp failures, lost video signal, network flapping, server overload.
- **Cyberattacks:** brute-forced admin accounts, stolen credentials, lateral movement from a weak IoT camera, sign defacement, data exfiltration, malicious traffic-light timing.

**And much activity looks suspicious but is legitimate:** a forgotten password, a large nightly backup to the cloud, an admin logging in from home over VPN+MFA, a planned city event that changes light timings.

### A2. Why it matters

- The consequences are **physical**: a 2-second green light, a fake "ROAD CLOSED" sign, or a broken ambulance-priority link affects public safety and emergency response.
- Attacks and faults **demand opposite responses**. An attack needs investigation and containment (isolate, reset credentials). A fault needs maintenance and recovery. Treating an attack as a fault leaves the attacker in control. Treating faults or legitimate activity as attacks floods operators with false alarms and can trigger disruptive shutdowns.
- Operators need **explanations and safe, prioritized actions**, not just alarms.

### A3. The proposed solution: NEXUS

An end-to-end, microservice-based **smart-city cyber control and monitoring platform** that:

1. ingests city logs plus external context (police, ambulance service, Waze);
2. normalizes and enriches them;
3. **classifies every 5-minute window as normal, fault or attack** with a **hybrid explainable detector**;
4. groups detections into incidents;
5. investigates attacks: entry point, affected and at-risk services, emergency impact;
6. recommends **risk-rated containment options that a human must approve**;
7. guides **prioritized recovery** with emergency services first;
8. streams everything live to a **SOC dashboard**.

A **labeled city simulator** closes the loop: approved actions actually change the simulated city.

### A4. Main technical innovations and design decisions

1. **Three-way classification (normal / fault / attack)** instead of binary anomaly detection. This is the central research framing.
2. **Hybrid late fusion.** Explainable, YAML-configurable rule engines (correlation sequences, lateral movement, fault patterns, context) are combined with a **Random Forest** over 57 domain features and an **Isolation Forest** novelty score. Agreement boosts confidence, a confident model can override the rules, and an unsure model only lowers confidence.
3. **Context-aware reasoning.** Police and Waze reports never trigger alerts. They **corroborate** an attack, **explain** suspicious activity such as road works, or measure **impact**. Granted ambulance requests are never counted as evidence.
4. **"Anomaly ≠ attack" principle.** Statistical anomalies (baseline z-scores, EWMA control charts) can support evidence but never produce an attack verdict on their own.
5. **Explainability end to end:** evidence event IDs, a reason text, ML top features with z-scores, an attack sequence, an entry point, the incident merge log with a rationale for each decision, and a rationale for each containment option.
6. **Human-in-the-loop safety:** no automatic execution, at most one recommendation, a risk matrix, `block_ip` never executable without an IP field, fingerprinted approvals in Contain, and idempotent approvals in Control.
7. **Explainable incident grouping:** hard constraints (verdict, time, attacker IP, category, shared component, evidence overlap) plus a scored best match, so one attack does not create dozens of tickets.
8. **Emergency-first recovery:** a topological priority order (`emergency_priority → traffic_flow → road_info → video_monitoring → parking`).
9. **Rigorous ground-truth hygiene:** labels never enter the event stream, severity is derived from content only, and faults never contain configuration changes.
10. **Contract-first microservices:** 10 shared JSON contracts and strict validation at every hop.

### A5. Detection methodology (one paragraph)

Each event triggers detection on the preceding 5 minutes. Rule engines produce weighted findings (anomaly < fault < suspicious < attack-indicator). Findings are clustered and grouped into independent evidence, then combined by **noisy-OR**. An **attack** verdict requires at least one attack indicator and either two or more independent pieces of evidence scoring at least 0.6, or one very strong indicator (≥ 0.8). In parallel (for windows with ≥ 100 events), 57 features feed a **Random Forest** that gives P(normal / fault / attack), and an **Isolation Forest** trained only on normal windows gives an anomaly percentile. **Late fusion** combines the rule and Random Forest verdicts, and the explanation carries features with high z-scores relative to normal behavior.

### A6. Research and evaluation approach

- **Data:** a seeded simulator with 5 attack, 6 fault and 8 ambiguous-legitimate scenarios over 6 assets plus 3 external sources. Events pass through the **real parser and detection intake**.
- **Samples:** 5-minute windows every 10 s. A window is labeled attack if it contains any attack event, otherwise fault if it contains any fault event, otherwise normal.
- **Split by simulation seed:** 14 training runs giving 9,662 windows, and 5 separate test runs giving 3,452 windows.
- **Comparison:** rules only vs. ML only vs. hybrid. The metrics are accuracy, per-class precision/recall/F1, macro-F1 and confusion matrices.

### A7. Results and their significance

- **Hybrid (production path): accuracy 0.98, macro-F1 0.98** on 1,151 held-out windows.
- **Rules alone: accuracy 0.507** on the **same** 1,151 windows. Adding ML is the key improvement.
- **Random Forest alone: accuracy 0.991** on all 3,452 test windows. This is a different subset, so it should not be compared head-to-head with the hybrid.
- The hybrid called **0 of 354 normal windows "attack"**. Its main residual error is 12 fault windows called attack.
- **Isolation Forest** mean anomaly percentile: normal 0.60 vs. fault 0.93 and attack 0.93. It flags abnormality well but **cannot separate a fault from an attack**. This justifies the supervised and rule layers.
- **Engineering quality:** 554 automated tests across 7 suites, all passing.

**Significance:** on this simulated city, combining domain rules with a supervised model turns an unreliable rule baseline into a highly accurate three-way classifier, while keeping explanations operators can act on.

### A8. Current limitations (must be presented honestly)

1. **Synthetic data only.** Training and testing use the same simulator, with only the seed differing. Real-world performance is unknown.
2. **Optimistic evaluation design:** heavily overlapping windows, a coarse "any event" labeling rule, unrealistic class balance, a single training run, and no confidence intervals.
3. **No incident-level or time-to-detect metrics.**
4. **The frontend is in progress.** Overview and Live Monitor are complete. The Alerts, Investigation, Analytics, Response and Pipeline pages are placeholders, and approval is not yet possible from the UI.
5. **The approval path bypasses Contain's safety layer.** Control sends approved actions directly to the simulator.
6. **Engineering:** a synchronous pipeline, in-memory state, no authentication, no Docker Compose, and no automated end-to-end test across all services.
7. **Investigation is rule-based**, with 3 attack types plus `unknown` and no MITRE ATT&CK mapping. Recovery is advisory only.

### A9. Future directions (recommendations, not implemented)

- Evaluate on real or public ICS/IoT datasets, and with leave-one-scenario-out tests for unseen attacks.
- Incident-level metrics, detection latency, false alarms per hour at realistic base rates, and confidence calibration.
- Finish the SOC screens (investigation, response with an approve button, analytics with EWMA charts).
- Route approvals through Contain's fingerprinted approval API.
- Asynchronous messaging (a broker), persistent storage, authentication, containerized deployment.
- MITRE ATT&CK for ICS mapping in Investigation. Optional LLM explanations (a validated Gemini hook already exists in Contain, off by default).
- Learn the domain constants (routine flows, safe ranges) from data instead of hard-coding them.

---

## Part B — Recommended slide structure (20 slides)

| # | Slide title | Main message | Key points | Recommended visual | Details in |
|---|---|---|---|---|---|
| 1 | **NEXUS: Cyber Control & Monitoring for Smart-City Infrastructure** | Title | Project name, tagline: "Is it an attack, a fault, or just unusual?" | City skyline / map of assets icon | 01 |
| 2 | **The Problem** | City infrastructure is safety-critical, and attacks and faults look alike | Traffic lights, cameras, signs, parking, ambulance priority; example consequences (2-s green, fake ROAD CLOSED sign) | 3-column graphic: Attack / Fault / Legitimate-but-unusual, with examples | 01 §1, 05 §1.1 |
| 3 | **Why It Matters** | Wrong classification means the wrong response | Attack → contain; fault → repair; normal → do nothing; cost of false alarms vs. missed attacks | Decision-consequence matrix (2×3) | 07 A2 |
| 4 | **Our Solution at a Glance** | An end-to-end pipeline from raw logs to approved response | The 8 capabilities in A3 | Horizontal pipeline: Ingest → Parse → Detect → Group → Investigate → Contain → Recover → Dashboard | 01 §2 |
| 5 | **The Simulated City** | A realistic, labeled testbed | 6 assets and their dependencies; police / MDA / Waze; 5 attack, 6 fault, 8 ambiguous scenarios; actions affect the city | Dependency graph of the 6 assets (mgmt-01 at the center; prio-01 → tc-01) | 01 §6, 05 §1.1 |
| 6 | **System Architecture** | Contract-first microservices with a central orchestrator | 7 services and ports; Control as hub; WebSocket to the UI | Mermaid architecture diagram from 02 §1 | 02 |
| 7 | **Event Lifecycle** | From raw log to decision, validated at every hop | raw → parse/enrich → 5-min window → detect → incident grouping → attack/fault branches | Flowchart from 03 §1 | 03 |
| 8 | **Attack Response Flow** | A human stays in the loop | investigation → options → **operator approval** → action → recovery; WS messages | Sequence diagram from 03 §7 | 03 §7 |
| 9 | **Detection Engine Architecture** | Three complementary views: rules, statistics, ML | intake → 4 rule engines + context → noisy-OR decision; 57 features → RF + IF → late fusion | Engine diagram from 04 §2 | 04 §2 |
| 10 | **Explainable Rules** | Attack chains, not single events | brute force → login → config change; lateral movement (port scan, chains); fault patterns (shared dependency); context roles; noisy-OR; attack needs ≥ 2 independent pieces of evidence or 1 strong one | Attack-chain timeline example (demo scenario: 5 failures → admin login → green_sec=2 → sign changed → Waze jam) | 04 §3–4 |
| 11 | **Machine Learning Layer** | Learning to separate fault from attack | 57 features in 6 groups; Random Forest (300 trees, balanced); Isolation Forest trained on normal only; z-score explanations | Feature-group table and top-features bar chart (05 §3.5) | 04 §5, 05 §3.5 |
| 12 | **Hybrid Fusion** | Agreement boosts confidence; a confident model corrects the rules | 3-case fusion table; θ = 0.6; conservative override to "needs review" | 3-row decision table or decision tree | 04 §6 |
| 13 | **Statistical Monitoring: EWMA & Baselines** | Anomalies support evidence but never convict on their own | EWMA control charts (α = 0.2, alarm at \|z\| ≥ 4, robust to outliers); baseline z ≥ 3 detector learned from 116 normal windows; novelty and rate spikes | Control chart (value, expected, ±band, anomaly dots); screenshot of parser `/dashboard` if available | 04 §7 |
| 14 | **Evaluation Methodology** | Held-out simulation seeds, three configurations | dataset generation, window labeling, 9,662 train / 3,452 test windows, seed split, metrics | Train/test split diagram | 05 §1–2 |
| 15 | **Results** | Hybrid reaches 98 % accuracy; rules alone 51 % | summary table (05 §3.1); hybrid confusion matrix; 0 normal windows called attack | Bar chart of accuracy and macro-F1 (rules vs. hybrid on the same subset; ML-only marked as measured on a different subset), plus a hybrid confusion-matrix heatmap | 05 §3 |
| 16 | **What the Results Do and Don't Prove** | Honest scope | synthetic only; overlapping windows; different subsets for ML-only; no incident-level metrics; IF can't separate fault from attack | Two-column "Shows / Does not show" | 05 §3.6, §4 |
| 17 | **SOC Dashboard** | Live situational awareness | WebSocket + lossless backfill; Overview KPIs and charts; Live Monitor and event drawer; alert logic; screens in progress | Screenshot of Overview (run the stack); otherwise a wireframe. Mark in-progress screens clearly. | 06 |
| 18 | **Quality & Engineering** | Built to be trusted | 554 automated tests, all passing; contract validation; deterministic IDs; idempotent approvals; ground-truth isolation | Test-suite table (05 §5) as a bar chart | 05 §5, 03 §10 |
| 19 | **Limitations & Future Work** | Clear path from prototype to deployment | A8 and A9 | Two-column list or roadmap | 07 A8–A9 |
| 20 | **Summary** | Explainable, hybrid, human-in-the-loop city cyber defense | 3 takeaways: three-way classification, hybrid explainable detection (98 % on held-out sims), safe human-approved response | Recap graphic | — |

*Optional backup slides:* incident grouping and merge scoring (03 §6), the containment option model and safety rules (02 §2.5), recovery prioritization (03 §8), API surface (02 §4), WebSocket message types (02 §3).

---

## Part C — Claims: safe vs. not safe

### C1. Safe to claim (verified in code, tests or the metrics file)

- Seven backend services plus a React frontend. FastAPI everywhere. WebSocket live updates.
- Three-way normal / fault / attack classification with confidence, evidence event IDs and a textual reason.
- Rules in 7 YAML files, changeable without code changes (tested).
- Random Forest (300 trees) + Isolation Forest (300 trees, normal-only), 57 features, late fusion with a 0.6 override threshold.
- The numbers in 05 §3 exactly as written, including their sample sizes.
- 554 automated tests, all passing on 2 Dec 2026.
- Human approval required before any containment action. At most one recommendation per incident.
- Simulator with 5 attack, 6 fault and 8 ambiguous scenarios. Labels kept out of the event stream.
- EWMA control charts (in the Parser analytics). Baseline z-score detector learned from 116 normal windows.

### C2. Do NOT claim

- That NEXUS was tested on real city or ICS data, or achieves 98 % "in the real world".
- That hybrid beats ML-only (they were measured on different subsets).
- That EWMA is part of the detection verdict (it is in the Parser analytics and dashboard).
- That the Isolation Forest votes in the final decision (only the Random Forest probabilities enter fusion; the IF score is reported as explanation).
- That operators approve or execute actions from the dashboard UI (not yet).
- That the Investigation and Response screens are complete.
- MITRE ATT&CK mapping, an LLM in detection, automatic containment, persistence, authentication, or production deployment.
- Any detection-latency, incident-level or real-time throughput figure (none was measured).
- The literature citations in the `model.py` docstring as validated findings of this project.

---

## Part D — Information still missing for a strong presentation

1. **Screenshots** of the live SOC Overview and Live Monitor, and of the parser `/dashboard`. These require running `python scripts/dev_stack.py --gen` plus `npm run dev` in `frontend/`.
2. A **controlled comparison** on the same windows (rules vs. ML vs. hybrid). This needs a re-run of `train_ml.py` with `--rules-every 1`.
3. **Detection latency**: time from the first attack event to the first attack verdict, from a replay run.
4. Team, course or hackathon context. The repository belongs to the GitHub organization "NEXUS-CyberHackathon-2026", and the starter kit references a system document (`NEXUS-מסמך-מערכת.pdf`) that is not in the repository.
5. Ownership of each service by sub-team (the folder names suggest separate teams: `Identification/`, `inhibition/nexus-team2/`, `investigation/`).

---

## Part E — Glossary for slides

| Term | Short definition |
|---|---|
| Window | The 5 minutes of events before the current event; the unit of detection |
| Verdict | normal / fault / attack |
| Finding | One rule hit with a kind and a weight |
| Noisy-OR | `1 − Π(1 − wᵢ)`: combines independent evidence weights into a single score |
| Late fusion | Combining the final outputs of two models (rules, ML), rather than their inputs |
| EWMA | Exponentially Weighted Moving Average: a smoothed mean and variance used for control-chart alarms |
| Isolation Forest | Unsupervised tree ensemble that scores how easy a point is to isolate (that is, how anomalous it is) |
| Random Forest | Supervised ensemble of decision trees that votes on a class |
| Macro-F1 | Average of the per-class F1 scores; treats all classes equally |
| Incident | A grouped case of related non-normal detections with a lifecycle phase |
| SOC | Security Operations Center |
| MDA | Magen David Adom, Israel's national EMS (ambulance priority requests) |
