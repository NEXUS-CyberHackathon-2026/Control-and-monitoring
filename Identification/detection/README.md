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

## המודל החישובי (ML) – הבחנה בין תקלה לתקיפה

מעל מנוע החוקים רצה שכבה חישובית (`engine/ml/`), ושתי ההחלטות מאוחדות (late fusion):

| רכיב | אלגוריתם (scikit-learn) | תפקיד |
|---|---|---|
| `features.py` | — | 57 מאפיינים לכל חלון. כל מאפיין מקודד תכונה שמבדילה בין תקלה לתקיפה: מקור חיצוני, כישלונות→הצלחה, הסלמת הרשאות, סריקה, הוצאת מידע (תקיפה) מול timeouts, קודי שגיאה, ירידה במדדים והתאוששות (תקלה) |
| `model.py` | `RandomForestClassifier` (Breiman 2001) | מסווג מפוקח normal / fault / attack עם הסתברויות |
| `model.py` | `IsolationForest` (Liu et al. 2008) | מאומן על חלונות תקינים בלבד, ומחזיר ציון חריגות 0–1 גם לתרחיש שלא נראה באימון |
| `fusion.py` | — | הסכמה מעלה את הביטחון. מודל בטוח (≥ `DETECT_ML_OVERRIDE`, ברירת מחדל 0.6) גובר על החוקים. מודל לא בטוח רק מוריד את הביטחון |

אימון והערכה (סימולציות של המחולל, פיצול לפי seed):
```bash
python tools/train_ml.py            # ~6 דקות → models/nexus_ml.joblib + models/nexus_ml.metrics.json
```
תוצאות על seeds שלא שימשו לאימון: חוקים בלבד 50.7% → Random Forest 99.1% → היברידי 98.0%.
הפירוט המלא נמצא ב-`models/nexus_ml.metrics.json`.

- `POST /detect` מחזיר את אותו חוזה (6 שדות). ה-`reason` כולל את ההסתברויות ואת המאפיינים המכריעים.
- `POST /detect/analysis` מוסיף את `analysis.ml` (הסתברויות, ציון חריגות, top_features עם z מול השגרה) ואת `analysis.fusion`.
- בחלון שיש בו פחות מ-`DETECT_ML_MIN_EVENTS` אירועים (ברירת מחדל 100) המודל נמנע וההחלטה נשארת לחוקים, כי המודל אומן על חלונות מלאים של 5 דקות.
- אם קובץ המודל חסר או ש-`DETECT_USE_ML=0`, השירות עובד עם החוקים בלבד.
- **מגבלה:** המודל אומן ונבדק על נתוני המחולל בלבד. לפני שימוש בנתונים אמיתיים צריך לאמן אותו מחדש עליהם.
