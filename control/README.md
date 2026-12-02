# Control and Monitoring

FastAPI orchestration service for the NEXUS microservices. It ingests raw records, coordinates parsing and detection, routes attacks to investigation and containment, routes faults to recovery, and broadcasts status updates to the UI.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Set the downstream service URLs in `.env`, then start the control service:

```powershell
uvicorn app.main:app --reload
```

Interactive OpenAPI documentation is available at `/docs`.

## Orchestration API

- `GET /health` — control-service health check.
- `POST /ingest` — ingest one raw record or a batch. Each record contains `source`, timezone-aware `received_at`, and `raw`.
- `GET /incidents` and `GET /incidents/{incident_id}` — inspect active and completed incidents.
- `POST /approve` — approve a containment option with `incident_id`, `option_id`, and `approved_by`. No generator action is sent before explicit approval.
- `POST /recover` — retry recovery for an incident using `incident_id`.
- `WS /ws` — receive event, detection, incident, incident_update, investigation, options, action, recovery, and component-status updates in the `{type, incident_id, time, data, seq}` envelope.

### Detection analysis, incident grouping and history (B1–B4, additive)

- **B1 – full analysis.** Control calls the detection service's `POST /detect/full` and stores the full report (Random Forest, Isolation Forest, rule engines, features, fusion). If the service has no `/detect/full`, Control falls back to `/detect`. The 6-field detection contract is unchanged.
  - Retention: the 1000 newest attack/fault analyses and the 300 newest normal ones (`ANALYSIS_RETENTION_*`).
  - Each incident's opening and latest analyses are pinned and never evicted.
- **B2 – incident grouping** (`app/services/incident_grouping.py`). A repeated detection is attached to an open incident only if all of these hold:
  - same verdict;
  - within the time window;
  - no disjoint external (attacker) IPs and no disjoint coarse categories;
  - at least one shared component;
  - evidence overlap of at least 25%.

  Every attach is logged with its rationale and the event IDs it added. A merge publishes a small `incident_update` message and does not re-run investigation or containment. A detection that continues after recovery reported `resolved` (requires ≥50% overlap) increments `detections_after_resolution` instead of opening a new incident.
- **B3** – `detection` messages carry `trigger_event_id`, `window_start`, `window_end` and `analysis_available`. Both `event` and `detection` messages carry `seq`.
- **B4** – read-only history (pagination by `after_seq` or `offset`, time filters by `since` and `until`):
  - `GET /events`, `GET /events/{id}`
  - `GET /detections`, `GET /detections/{id}`, `GET /detections/{id}/analysis`
  - `GET /incidents?status=&verdict=&updated_since=&offset=&limit=` (no parameters = previous behavior)
  - `GET /incidents/{id}/events|detections|options|recovery|actions`
  - `GET /components`, `GET /stats`
- **Integration fixes.**
  - The investigation report's extra fields (confidence, at-risk components and services, limitations, …) are now accepted and kept.
  - When the investigation has no `entry_point`, containment gets the first affected component instead; this is recorded in `containment_entry_point_fallback`.
  - Faults (which skip investigation) send recovery a minimal investigation built from the detection; it is stored as `recovery_context`.

Run the whole stack locally with `python scripts/dev_stack.py` from the repository root. Replay simulated data with `python scripts/replay_to_control.py`.

Supported `source` values are `city_system`, `police`, `mda`, and `waze`. Batch requests are JSON arrays of records using the same shape:

```json
{
  "source": "city_system",
  "received_at": "2026-01-15T10:00:00Z",
  "raw": {
    "message": "Example raw record"
  }
}
```

## Downstream services

Configure `PARSER_SERVICE_URL`, `DETECT_SERVICE_URL`, `INVESTIGATE_SERVICE_URL`, `CONTAIN_SERVICE_URL`, `RECOVER_SERVICE_URL`, and `GENERATOR_SERVICE_URL` in `.env`. The control service calls the documented service paths; `SERVICE_TIMEOUT_SECONDS` sets the HTTP timeout. `ASSETS_FILE`, `DETECTION_WINDOW_MINUTES`, and `RECOVERY_ATTEMPT_LIMIT` configure component metadata and orchestration behavior. Missing URLs and invalid downstream responses fail explicitly.

`POST /api/v1/events`, `/api/v1/incidents`, and `/api/v1/approvals` remain available for the original control-and-monitoring API.

## Operational notes

State is currently process-local and in-memory; it is lost on restart and is not shared across workers. Use a durable database and shared state before production deployment. Add authentication, authorization, transport security, and audit retention before exposing the API beyond a trusted development environment.

## Tests

```powershell
pytest
```



# תיאור זרימה בעברית: 
התיאור המלא של תרשים הזרימה המרוכז (Hub & Spoke), שבו **מערכת הבקרה והניהול** משמשת כצומת המרכזית היחידה המקשרת בין כל הרכיבים:

### 1. קליטת נתונים ועיבוד ראשוני

1. **מקורות מידע (מערכות העיר):** רמזורים חכמים ומצלמות תנועה מזרימים לוגים גולמיים בזמן אמת אל **מערכת הבקרה והניהול**.
2. **עיבוד מידע:** מערכת הבקרה מעבירה את הלוגים הגולמיים למיקרו-סרוויס **עיבוד מידע**, אשר מנקה ומנרמל אותם, ומחזיר את הנתונים המעובדים בחזרה למערכת הבקרה.
3. **זיהוי אנומליות ואירועים:** מערכת הבקרה שולחת את הנתונים המעובדים למיקרו-סרוויס **זיהוי אנומליות**. סרוויס זה מסווג האם מדובר באירוע שגרתי, תקלה טכנית או חשד גבוה למתקפת סייבר, ומחזיר את תוצאת הסיווג למערכת הבקרה.

---

### 2. חקירה ובלימה (במקרה של חשד למתקפת סייבר)

4. **מערכת מחקר (חקירת אירוע):** כאשר מתקבל דיווח על חשד גבוה לתקיפה, מערכת הבקרה מעבירה את נתוני האירוע למיקרו-סרוויס **מחקר**, הבודק מה קרה, מה נפגע ומהי רמת החומרה.
5. **העברת מסקנות ביניים:** תוך כדי החקירה, מערכת המחקר שולחת **מסקנות ביניים** בחזרה למערכת הבקרה.
6. **מערכת בלימה (AI):** מערכת הבקרה מעבירה את מסקנות הביניים למיקרו-סרוויס **בלימה**, המג'נרט באמצעות AI רעיונות והמלצות לעצירת המתקפה, ומחזיר אותם למערכת הבקרה.
7. **תגובה בשטח:** מערכת הבקרה שולחת את המלצות הבלימה בחזרה אל **מערכות העיר** (רמזורים/מצלמות) כדי לסייע בבלימת התקיפה.

---

### 3. סיום החקירה והתאוששות

8. **סיכום מפורט:** בסיום עבודתה, מערכת המחקר מעבירה למערכת הבקרה **סיכום מפורט** של האירוע.
9. **מערכת התאוששות:** מערכת הבקרה מעבירה את סיכום האירוע למיקרו-סרוויס **התאוששות**. סרוויס זה מגדיר תוכנית פעולה להחזרת המצב לקדמותו (למשל, תעדוף פינוי פקקים עבור רכבי חירום של מד"א), ומחזיר את שלבי ההתאוששות למערכת הבקרה.

---

### 4. שיקוף נתונים בזמן אמת (במקביל לכל התהליך)

* **מערכת תצוגה (Frontend / Dashboard):** מערכת הבקרה מזרימה באופן חד-כיווני ורציף את כלל הנתונים לדשבורד: לוגים בסטרימינג, התראות על מתקפות סייבר שאותרו, והמלצות הבלימה של ה-AI. הדשבורד מיועד לתצוגה והתרעה בלבד (גרפים, מפות, סימונים אדומים/אזעקות) ואינו שולח פקודות בחזרה לשרת.