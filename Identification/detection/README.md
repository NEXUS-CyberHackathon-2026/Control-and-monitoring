# NEXUS Detection (`detect`)

רכיב הזיהוי של NEXUS. הוא מקבל מהבקרה חלון של אירועים מנורמלים, מצליב בין הרכיבים ובין המקורות, ומחזיר אחת משלוש החלטות: `normal`, `fault` או `attack`, יחד עם הראיות.

## התקנה
```bash
cd detection
python -m venv .venv
.venv\Scripts\activate          # Windows   (Mac/Linux: source .venv/bin/activate)
pip install -r requirements.txt
```

## הרצת הבדיקות
```bash
pytest -v
```

## הפעלת השרת
```bash
python main.py                  # פורט 8003 כברירת מחדל. לשינוי: set DETECT_PORT=8010
```
- Swagger לבדיקה ידנית: http://localhost:8003/docs
- בדיקת בריאות: `curl http://localhost:8003/health`

## שליחת תרחיש הדמו
```bash
curl -X POST http://localhost:8003/detect -H "Content-Type: application/json" --data @data/sample_events.json
curl -X POST http://localhost:8003/detect/analysis -H "Content-Type: application/json" --data @data/sample_events.json
```

## Endpoints
| Method | Path | מה מחזיר |
|---|---|---|
| GET | `/health` | `{"service": "detect", "status": "ok"}` |
| POST | `/detect` | **DETECTION לפי החוזה**: 6 שדות בדיוק. זה מה שהבקרה צורכת |
| POST | `/detect/analysis` | דוח מלא: נקודת כניסה, רצף אירועים, תוצאות כל מנוע, הקשר חיצוני. **לא חלק מהחוזה** |

## חיבור לבקרה (ctrl)
הבקרה שולחת `POST http://<host>:8003/detect` עם `{window_start, window_end, events[]}`. כל אירוע בבקשה הוא EVENT שכבר עבר נרמול ב-Parser.
הרכיב לא שומר מצב בין בקשות. אותה בקשה תחזיר תמיד את אותה תשובה, כולל אותו `detection_id`.

## שינוי ספים בלי לגעת בקוד
- `rules/*.yaml`: ספי החוקים, המשקלים והמדיניות.
- `data/baseline_data.json`: ההתנהגות הרגילה של כל רכיב, הטווחים וקצב הדיווח.
- למידת baseline מנתונים תקינים: `python -m services.baseline_manager learn normal_windows.json data/baseline_data.json`

מדריך הבנייה המלא, שלב אחר שלב: `docs/BUILD_GUIDE.md`.

## התאמה ל-Generator שלנו (gen/gen.py)

ה-intake (`services/event_intake.py`) מתאים את שמות השדות ש-gen כותב בלוג ה-key=value לשמות שהמנועים קוראים.
שם קנוני שה-Parser כבר שולח תמיד קודם.

| event_type | gen | נקרא כ- |
|---|---|---|
| NETWORK | `src`, `dst`, `bytes` | `src_ip`, `dst_ip`, `bytes_sent` + `src_component`/`dst_component` לפי ה-IP ב-assets |
| CONTENT_CHANGE | `old`, `new` | `old_text`, `new_text` |
| STATUS | `stream=lag` | `status=degraded` |
| HEALTH | `cpu` | `metric=cpu_pct`, `value` |
| כל סוג | `actor` בתוך details | `actor` עליון |

כיוון התקשורת: gen רושם תעבורה רגילה על `mgmt-01` (המקבל) עם `src`=IP של השולח, ולכן השולח נקבע לפי
`src_component` (שדה וירטואלי `origin`), ולא לפי `component_id`.

### baseline ובדיקה מול gen (בלי להריץ שרתים)

```
python -m tools.gen_replay windows normal_windows.json --minutes 120 --seed 7
python -m services.baseline_manager learn normal_windows.json data/baseline_data.json
python -m tools.gen_replay eval            # התרחיש המלא מול התוויות של gen
```

בדיקות היחידה משתמשות ב-baseline ידני קבוע (`tests/fixtures/baseline_manual.json`), כך שלמידה מחדש לא שוברת אותן.
בבקרה: `DETECT_SERVICE_URL=http://localhost:8003`.
