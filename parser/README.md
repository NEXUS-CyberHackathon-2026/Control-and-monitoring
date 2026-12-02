# NEXUS Processing (`parser`)

מעבד המידע: מקבל רשומות גולמיות (לפי `event_examples.json`) ומחזיר EVENT אחיד ומועשר. במקביל הוא בונה אנליטיקה זורמת שמוכנה לגרפים ולחיפוש אנומליות.

```bash
pip install -r requirements.txt
python parser.py                     # פורט 8002 (PARSER_PORT)
# דשבורד חי: http://127.0.0.1:8002/dashboard
pytest test_parser.py
```

## קלט: שני פורמטים
| פורמט | מבנה | מתי |
|---|---|---|
| Control | `{source, received_at, raw}`. ב-city_system ה-`raw` הוא מחרוזת `"<ts> <comp> <TYPE> k=v ..."`, ובשאר המקורות מילון | זה מה שהבקרה שולחת (`POST /parse`) |
| Dataset | 8 שדות: `event_id, timestamp, received_at, source, component_id, event_type, severity, raw` | קבצי dataset של המחולל |

הכינויים מהתיעוד (`tl-01`, `sign-01`, `park-01`) ממופים לרכיבים האמיתיים (`tc-01`, `vms-01`, `pk-01`).

## פלט: EVENT מועשר
שדות החוזה (`02_event.json`) נשמרים כמו שהם: `event_id, time, source, component_id, event_type, actor, details`. לצידם נוספים:

| שדה | מה |
|---|---|
| `received_at`, `ingest_delay_sec` | זמן הקבלה והשהיית המקור |
| `severity`, `severity_level` | החומרה מהמחולל, וגם כמספר 0–3 לגרפים |
| `generator_event_id` | להתאמה מול `labels.jsonl` |
| `component_type`, `zone`, `category` | מתוך assets. הקטגוריה היא אחת מ: telemetry / network / auth / change / external |
| `metrics` | **מספרים בלבד** לגרפים: `cpu_pct, memory_pct, fps, latency_ms, battery, signal_dbm, green_sec, bytes_sent, external_dst, failed, delta, delta_pct, level...` |
| `tags` | לסינון: `external_src`, `unusual_flow`, `privilege_escalation`, `unknown_sign_message`, `unsafe_green_sec`, `login_from_component`, `status:degraded`, `error:E_NO_SIGNAL`... |

## אנליטיקה וחריגות (`processing/analytics.py`)
- **EWMA control chart** (Roberts 1959) לכל מדד של כל רכיב. ערך שחורג ב-4σ מהצפוי מסומן כ-`metric_spike`. כל נקודה בסדרה כוללת `expected/upper/lower` כדי לצייר את פס הנורמה.
- **Rate spikes**: אותו EWMA על ספירות לכל דלי זמן (כישלונות התחברות, חיבורים שנכשלו, MB לחו"ל, פורטים שונים).
- **Novelty**: IP חיצוני חדש, זרימת רשת חדשה, משתמש חדש ברכיב.
- **Rule tags**: תגית מצב (למשל השלט מציג הודעה לא מאושרת) מסומנת פעם אחת, במעבר למצב. ה-heartbeats שבאים אחריה לא מסומנים שוב.

| Endpoint | גרף מתאים |
|---|---|
| `GET /analytics/volume` | עמודות מוערמות לפי קטגוריה/חומרה (`label_*` כשיש תוויות) |
| `GET /analytics/security` | קווים: כישלונות התחברות, חיבורים שנכשלו, שינויים, MB לחו"ל |
| `GET /analytics/metrics/{metric}?component_id=` | control chart: ערך + פס EWMA + נקודות חריגה |
| `GET /analytics/heatmap` | רכיב × זמן: מספר החריגות |
| `GET /analytics/network` | גרף תקשורת (צמתים וקשתות, routine או לא) |
| `GET /analytics/anomalies` | טבלת חריגות (`?kind=&component_id=&min_score=`) |
| `GET /analytics/overview` | אריחי KPI, מצב רכיבים, IP חיצוניים, משתמשים |
| `GET /analytics/charts` | הכל יחד |

## עיבוד offline
```bash
python process_dataset.py --simulate 60 --seed 7 --out report         # מריץ את המחולל
python process_dataset.py ../gen/out/events.jsonl --out report         # dataset קיים (+labels.jsonl לידו)
```
הפקודה יוצרת את הקבצים `events.jsonl`, `events.csv` (כל metric בעמודה נפרדת), `charts.json`, `anomalies.csv` (עם התווית האמיתית) ו-`dashboard.html`. הדשבורד נפתח בדפדפן בלי שרת.
