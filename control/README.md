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
- `WS /ws` — receive event, detection, incident, investigation, options, action, recovery, and component-status updates in the `{type, incident_id, time, data}` envelope.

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