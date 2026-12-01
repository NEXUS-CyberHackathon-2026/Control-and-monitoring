# NEXUS — ערכת התחלה לצוותים

## מה יש כאן

| קובץ | מה זה |
|---|---|
| `NEXUS-מסמך-מערכת.pdf` | הסבר מלא: זרימה, תבניות JSON, חלוקת צוותים |
| `assets.json` | רשימת הרכיבים ומפת התלויות. **כל השירותים טוענים אותו** |
| `contracts/` | דוגמת JSON אמיתית לכל הודעה במערכת. מספר הקובץ = מספר הסעיף ב-PDF |

## כללים

1. **לא משנים** את `assets.json` או את `02_event.json` בלי לעדכן את כולם.
2. **הצעד הראשון של כל צוות:** להקים את ה-endpoint שלו כך שיחזיר את קובץ הדוגמה מ-`contracts/` כמו שהוא (Mock). כך הבקרה והפרונט יכולים להתחבר מיד, עוד לפני שיש לוגיקה.
3. כל שירות חושף `GET /health` (ראו `10_health.json`).
4. זמנים ב-UTC.

## מה כל צוות צריך

| צוות | שירות | מקבל (דוגמה) | מחזיר / שולח (דוגמה) |
|---|---|---|---|
| צוות 1 | מחולל `gen` | `08_action.json` | `01_raw_*.json` (4 מקורות), `08_action_result.json` |
| צוות 1 | זיהוי `detect` | `04_detect_request.json` | `04_detection.json` |
| צוות 3 | מעבד `parser` | `01_raw_*.json` | `02_event.json` |
| צוות 3 | בקרה `ctrl` | כל הקבצים | `03_ui_envelope.json`, `03_ui_component_status.json`, `05_incident.json`, `09_recover_request.json` |
| צוות 2 | מחקר `investigate` | `05_incident.json` | `06_finding.json` (לבלימה), `06_investigation.json` (לבקרה) |
| צוות 2 | התאוששות `recover` | `09_recover_request.json` | `09_recovery.json` |
| AI בלימה | בלימה `contain` | `06_investigation.json`, `06_finding.json` | `07_options.json` (לבקרה), `08_action.json` (למחולל) |
| צוות 4 | פרונט `ui` | `03_ui_*.json` + `data` מכל השאר | `03_approve.json` |
| ניהול | בדיקה ומדידה | הכל | — |

## Endpoints

| שירות | Method | Path |
|---|---|---|
| ctrl | POST | `/ingest`, `/approve` |
| ctrl | WS | `/ws` |
| parser | POST | `/parse` |
| detect | POST | `/detect` |
| investigate | POST | `/investigate` |
| contain | POST | `/contain`, `/contain/finding` |
| gen | POST | `/gen/action` |
| recover | POST | `/recover` |
| כולם | GET | `/health` |
