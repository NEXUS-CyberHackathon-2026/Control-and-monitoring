# NEXUS – צוות 2: בלימה (contain) + התאוששות (recover)

שני שירותים עצמאיים עם לוגיקה אמיתית, 230 בדיקות pytest.
- **contain:** חלופות בלימה לפי גרף התלויות, הערכת סיכון, דירוג והמלצה, ממשק ל-AI, אישור וביצוע (שליחה למחולל כבויה כברירת מחדל). פירוט: `services/contain/INTEGRATION.md`.
- **recover:** מצב כל שירות, סדר שחזור לפי עדיפות ותלויות, `next_step`, `progress_pct` ו-`overall` (`resolved` כשהכל תקין). כללים: `services/recover/policy.py`.

בתרחיש הדמו שני השירותים מחזירים פלט באותו מבנה כמו קבצי הדוגמה, ו-recover מחזיר בדיוק את `09_recovery.json`.

| שירות | פורט ברירת מחדל | Endpoints |
|---|---|---|
| contain | 8005 | `POST /contain/finding`, `POST /contain`, `GET /health`, ממשקי אישור הדגמה (ראו INTEGRATION.md) |
| recover | 8006 | `POST /recover`, `GET /health` |

## התקנה והרצה (Windows / PyCharm)

נדרש Python 3.10 ומעלה.

```bat
cd nexus-team2
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -v

:: כל שירות בחלון CMD נפרד
python -m services.contain
python -m services.recover
```

ב-PyCharm: Run → Edit Configurations → `+` → Python.
בשדה Script בוחרים **Module name**, ושם כותבים `services.contain` (ובקונפיגורציה שנייה `services.recover`).
Working directory: תיקיית `nexus-team2`.
לבדיקות: `+` → pytest, ומצביעים על התיקייה `tests`.

## משתני סביבה (לאינטגרציה)

| משתנה | ברירת מחדל | למה |
|---|---|---|
| `PORT` | 8005 / 8006 | פורט השירות |
| `HOST` | `127.0.0.1` | לשים `0.0.0.0` כדי שמחשבים אחרים ברשת יוכלו להתחבר |
| `NEXUS_KIT_DIR` | `./NEXUS-starter-kit` | איפה נמצאת הערכה |
| `NEXUS_CONTRACTS_DIR`, `NEXUS_ASSETS_PATH` | נגזרים מ-`NEXUS_KIT_DIR` | דריסה נקודתית |
| `GEN_URL` | `http://127.0.0.1:8001` | כתובת המחולל |
| `GEN_DRY_RUN` | `1` | `0` = הבלימה שולחת פעולות מאושרות למחולל באמת |

דוגמה ב-CMD: `set HOST=0.0.0.0 && set PORT=9005 && python -m services.contain`

## Swagger UI

פותחים `http://127.0.0.1:8005/docs` (contain) או `http://127.0.0.1:8006/docs` (recover).
לוחצים על endpoint → **Try it out** → מדביקים את תוכן קובץ הדוגמה → **Execute**.

| Endpoint | מה מדביקים | מה אמור לחזור |
|---|---|---|
| `POST /contain/finding` | `06_finding.json` | `{"status": "ok"}` |
| `POST /contain` | `06_investigation.json` | חלופות במבנה של `07_options.json` |
| `POST /recover` | `09_recover_request.json` | בדיוק `09_recovery.json` (משנים מצבים ורואים את התוכנית מתעדכנת) |
| קלט שגוי (למשל `"severity": "huge"`) | | 422 עם הסבר על השדה |

## מבנה הקוד

```
services/
  common/       משותף לשני השירותים
    config.py      הגדרות ונתיבים
    loader.py      טעינת JSON + ContractLoadError
    schemas.py     מודלים של Pydantic לפי החוזים
    validation.py  בדיקה שה-component_id קיים ב-assets.json
  contain/      רכיב 5
    main.py        create_app + ה-endpoints
    service.py     ContainService: מחבר את כל השלבים, אישור וביצוע
    graph.py       גרף תלויות + DFS
    policy.py      כל ההנחות העסקיות
    candidates.py, impact.py, assessment.py, ranking.py, incidents.py
    ai_interface.py  ממשק ל-AI (AIAdvisor)
    gen_client.py  GenClient: שליחה למחולל (dry_run לפי GEN_DRY_RUN)
    INTEGRATION.md ממשקים לתיאום עם AI, בקרה ומחולל
  recover/      רכיב 6
    main.py        create_app + ה-endpoints
    service.py     RecoverService: מצבים, עדיפויות, next_step, התקדמות
    policy.py      סדר שחזור, ציונים וטקסטים של next_step
tests/          pytest + TestClient
```

השכבות מופרדות: `main.py` מקבל ומאמת קלט, ו-`service.py` מחליט מה עונים.
כדי לשנות מדיניות משנים רק את `policy.py` של השירות, בלי לגעת באלגוריתם.


## Recovery – assumptions and verification
Recovery is stateless: each request must include the latest statuses. Missing
incident entry point, affected components, providers of affected services, and
successfully acted-on targets are conservatively treated as degraded until
reported. Unrelated unreported assets are outside the progress denominator.
Progress is the mean component health score (ok=1, degraded=0.5,
down/isolated=0); this is a proposed policy matching the demo, not a specified
formula in the system document. The service order uses topological constraints
among impaired services, with deterministic policy tie-breaking. Cyclic or
blocked dependencies are flagged in next_step. Recovery does not execute
actions. Before reconnecting an isolated component, confirm the threat is
removed and obtain approval. A service-less component such as the management
server affects progress and resolved, but has no separate service row under
the existing contract. Fault-only requests without investigation remain
unsupported until the contract is agreed. AI and live generator integration
are unchanged.

## חיבור AI אופציונלי (Gemini)

ברירת המחדל היא דירוג חוקים בלבד. המתאם החדש נמצא ב-`services/contain/ai_advisor.py`, וההנחיות ב-`prompts.py`. אין צורך בספריות נוספות. `216` בדיקות עברו בסביבת הפיתוח; בדיקות ה-API משתמשות ב-MockTransport, לא במודל חי.

הפעלה ב-PowerShell, רק לאחר קבלת הרשאה לשלוח נתוני סימולציה לספק ובחירת מודל זמין בחשבון:

```powershell
$env:GEMINI_API_KEY = Read-Host 'Gemini API key'
$env:NEXUS_AI_MODEL = Read-Host 'Available Gemini model ID'
$env:NEXUS_AI_ENABLED = '1'
$env:GEN_DRY_RUN = '1'
python -m services.contain
```

אין לשתף מפתח או להכניסו ל-ZIP. `.env.example` הוא דוגמה בלבד ואינו נטען אוטומטית. ללא הגדרה מפורשת ומפתח, לא מתבצעת קריאת AI. בחיבור פעיל מגבלת המתנה היא 12 שניות, ו-timeout של HTTP הוא 10 שניות לכל שלב תקשורת; במקרה כשל חוזרים לדירוג החוקים. ההמתנה המוגבלת אינה מבטיחה ביטול בקשת הרשת. טקסט ה-AI מצורף ל-reason לאחר `AI:` אם התקבל הסבר תקין. עדיין לא נבדק מודל חי. אין שינוי בחוזים או בהתאוששות. אין להפעיל שליחה למחולל לפני התיאום.

## הרצת בלימה מקומית עם שמירת מצב (PowerShell)

```powershell
$env:NEXUS_APPROVAL_TOKEN = "demo-only"
$env:GEN_DRY_RUN = "1"
$env:NEXUS_AI_ENABLED = "0"
python -m services.contain
```

מסד הדמו נוצר אוטומטית ב-`data/contain-demo.sqlite3`. אין צורך ליצור אותו ידנית. לאחר אתחול יש לשלוח את החקירה מחדש; פעולות שכבר אושרו ובוצעו בהדמיה לא יבוצעו שוב. טוקן הדמו אינו מתאים לפריסה אמיתית. אין לשנות `GEN_DRY_RUN` לצורך ההדגמה. פרטים ומגבלות ב-`services/contain/INTEGRATION.md`, סעיף 6.
