# מדריך בנייה – רכיב Detection, שלב אחר שלב

המדריך מסביר לכל שלב איזו תיקייה ליצור, אילו קבצים לשים בה, מה התפקיד של כל קובץ, מה הוא מאפשר לזהות, ואיזו בדיקה מוודאת שהוא עובד.
הקוד המלא של כל קובץ נמצא בפרויקט, תחת אותו נתיב בדיוק.

---

## 0. מה הרכיב מקבל ומה הוא מחזיר

**הקלט (מהבקרה):** `POST /detect` עם `{window_start, window_end, events[]}`. האירועים כבר מנורמלים, כלומר עברו את ה-Parser.

**מה הרכיב עושה עם החלון:**
1. בודק את האירועים: תקינות, המרה ל-UTC, מיון, הסרת כפילויות.
2. מאחד את כל המידע שקשור לכל רכיב. זה כולל אירועים שבהם הרכיב הוא המקור, ה-actor או היעד, אירועים של רכיבים שכנים לפי `depends_on`, אירועים עם אותו IP או אותו משתמש, ודיווחים חיצוניים מהעירייה, Waze, המשטרה ומד"א.
3. מריץ ארבעה מנגנונים: Lateral Movement, Correlation, Anomaly ו-Fault.
4. המנגנונים משתפים מידע: חוקי הקורלציה משלבים ממצאים של מנגנונים אחרים, ואחר כך כל הממצאים הקשורים מקובצים ל"אירוע מועמד" (Cluster).
5. מוסיף הקשר חיצוני: דיווח שמסביר את הפעילות, דיווח שמחזק את החשד, דיווח על השפעה בשטח, או פעילות לגיטימית.
6. ה-Decision Engine מחליט: normal, fault או attack, ומחשב גם confidence וגם severity.

**הפלט:**
- `POST /detect`: אובייקט **DETECTION לפי החוזה**, עם 6 שדות בדיוק.
- `POST /detect/analysis`: הדוח המלא שהפרומפט ביקש, כולל נקודת כניסה, רצף אירועים, תוצאות כל מנוע, הקשר חיצוני, מידע חסר והמלצה לשלב הבא.

---

## 1. החלטות שקיבלתי כשהפרומפט סתר את מסמך NEXUS

| נושא | מה הפרומפט ביקש | מה המסמך קובע | מה עשיתי |
|---|---|---|---|
| פורמט התשובה | JSON עשיר (classification, severity, entry_point...) | DETECTION עם 6 שדות. הבקרה לא מוכנה לקבל שדות נוספים | `/detect` מחזיר את החוזה כמו שהוא. הדוח העשיר זמין ב-`/detect/analysis` נפרד, שאפשר להציע לצוות |
| `incident_id` | Detection מחזיר אותו | הבקרה יוצרת אותו | Detection לא ממציא `incident_id`. העקביות נשמרת דרך `detection_id` דטרמיניסטי |
| "חריגה לבדיקה" | תוצאה רביעית | verdict יכול להיות רק normal, fault או attack | verdict=`normal`, ובדוח `status: "needs_review"`. האינדיקציות נשמרות ב-evidence וב-reason |
| נקודת כניסה והיקף | Detection קובע אותם | תפקיד של Investigate | Detection מציע **נקודת כניסה אפשרית** (`certainty: "possible"`). הקביעה הסופית נשארת למחקר |
| "AI שלומד" | מנוע AI | אסור להשתמש ב-API חיצוני | סטטיסטיקה מוסברת (z-score, יחס לממוצע, טווחים) ופקודת `learn` שבונה baseline מחלונות תקינים. כך אפשר להסביר כל החלטה ב-reason |
| דיווחי עירייה על עבודות | חובה להתחשב בהם | אין סוג אירוע כזה בחוזה | `context.yaml` מזהה `MAINTENANCE`/`ROAD_WORK` או `details.report_type=road_work`. **צריך אישור מה-Parser** |
| "חיישני תנועה" | ברשימת הרכיבים | לא קיימים ב-assets.json | לא הומצאו. עובדים רק עם 6 הרכיבים שבקובץ |

---

## 2. מבנה התיקיות הסופי

```
detection/
├── main.py                  הפעלת השרת
├── config.py                נתיבים ופורט
├── requirements.txt
├── pytest.ini               מאפשר לבדיקות לייבא את הקוד
├── README.md
├── api/                     ← Python Package
│   ├── schemas.py           מודלי Pydantic (החוזה + הדוח)
│   └── routes.py            /health, /detect, /detect/analysis
├── engine/                  ← Python Package – מנועי הזיהוי
│   ├── models.py            Event, Finding, Cluster, ContextItem
│   ├── lateral_movement.py  מנגנון 1
│   ├── correlation_engine.py מנגנון 2
│   ├── anomaly_detection.py מנגנון 3
│   ├── fault_detection.py   הבחנה בתקלות
│   ├── context_analyzer.py  עירייה/Waze/משטרה/מד"א
│   ├── decision_engine.py   מנגנון 4
│   └── detection_engine.py  המנצח – מחבר הכל
├── services/                ← Python Package – שירותי עזר
│   ├── event_intake.py      תקינות, UTC, מיון, כפילויות
│   ├── component_graph.py   מפת רכיבים (NetworkX)
│   ├── event_collector.py   איסוף כל האירועים הקשורים לרכיב
│   ├── baseline_manager.py  baseline: קריאה + למידה
│   ├── rule_loader.py       טעינה ובדיקה של YAML
│   ├── evidence_builder.py  ניסוח reason, ראיות, רצף
│   └── event_utils.py       פונקציות עזר משותפות
├── utils/                   ← Python Package
│   └── time_utils.py        זמנים ב-UTC
├── rules/                   ← Directory – כל הספים
│   ├── policy.yaml  lateral_movement.yaml  correlation.yaml
│   ├── anomaly.yaml  faults.yaml  context.yaml  decision.yaml
├── data/                    ← Directory
│   ├── assets.json          עותק של הקובץ המשותף
│   ├── baseline_data.json   התנהגות רגילה
│   └── sample_events.json   תרחיש הדמו
├── docs/                    ← Directory
│   ├── BUILD_GUIDE.md  parser_field_requests.md  demo_output.json
└── tests/                   ← Python Package – 86 בדיקות
```

---

## שלב 1: פרויקט וסביבה ב-PyCharm

1. **File → New Project**. Location: `...\detection`. Interpreter: **New virtualenv** עם Python 3.10 ומעלה. ← **Create**
2. מעתיקים את `requirements.txt` לשורש הפרויקט, ואז מריצים ב-Terminal של PyCharm (Alt+F12):
   ```bash
   pip install -r requirements.txt
   ```
   הפקודה מתקינה את FastAPI (השרת), Uvicorn (מריץ את השרת), Pydantic (בדיקת מבנה JSON), PyYAML (קריאת החוקים), NetworkX (גרף הרכיבים), ו-pytest ו-httpx (בדיקות).
3. מגדירים את pytest כ-test runner: **Settings → Tools → Python Integrated Tools → Default test runner: pytest**.

## שלב 2: יצירת התיקיות

לוחצים מקש ימני על `detection` ובוחרים **New**:
- **Python Package**: `api`, `engine`, `services`, `utils`, `tests`. PyCharm יוצר בכל אחת קובץ `__init__.py`, וזה מה שמאפשר `import`.
- **Directory**: `rules`, `data`, `docs`. אלה תיקיות של נתונים, לא של קוד.

---

## שלב 3: הגדרות ונתונים (לפני הקוד)

| נתיב | מטרה | מה בתוכו | מה זה נותן |
|---|---|---|---|
| `config.py` | מקום אחד לכל הנתיבים | `ASSETS_PATH`, `BASELINE_PATH`, `RULES_DIR`, `PORT` (אפשר לשנות דרך `DETECT_PORT`) | אם מזיזים קובץ, מעדכנים רק כאן |
| `data/assets.json` | מפת העיר | 6 הרכיבים מהמסמך עם ip, zone, services, depends_on ו-fallback | מי מנהל את מי, ומי רגיש |
| `data/baseline_data.json` | איך נראית פעילות רגילה | לכל סוג רכיב: קצב דיווח, שעות פעילות וממוצעים. לכל רכיב: יעדים ופורטים מוכרים. `config_ranges` (למשל green_sec בין 10 ל-120) | בסיס לזיהוי חריגות. **אלה ערכים ידניים עם n=0**, ויש להחליף אותם בלמידה |
| `data/sample_events.json` | תרחיש הדמו | 16 אירועים מנורמלים, מ-10:00 עד 10:08:30 | בדיקה מקצה לקצה |
| `rules/policy.yaml` | מדיניות | רכיבים רגישים, פעולות שדורשות הרשאה, פורטי ניהול, מקורות חיצוניים | מי מורשה לגשת לאיזה רכיב |
| `rules/lateral_movement.yaml` | ספי תנועה רוחבית | 4 יעדים בתוך 120 שניות, 10 פורטים בתוך 60 שניות, 3 חסימות, רצף של 2 קפיצות ומעלה | |
| `rules/correlation.yaml` | חוקי קורלציה | 6 חוקי אירועים ו-2 חוקי ממצאים (פירוט בשלב 8) | חוק חדש = בלוק YAML חדש, בלי לשנות קוד |
| `rules/anomaly.yaml` | ספי חריגות | z=3, פי 3 מהממוצע, מינימום 10 דגימות, משקל לכל בדיקה | |
| `rules/faults.yaml` | ספי תקלות | סוללה מתחת ל-15%, 3 שגיאות בתוך 5 דקות, שתיקה, תלות משותפת | |
| `rules/context.yaml` | הקשר חיצוני | מילות מפתח לסתירה ("אבל הכביש פתוח"), סוגי עבודות מתוכננות, מד"א כפעילות לגיטימית | |
| `rules/decision.yaml` | כללי ההחלטה | 2 ראיות עצמאיות, ציון של 0.6 לפחות, אינדיקטור חזק מ-0.8, כללי חומרה | |

---

## שלב 4: תשתית

| נתיב | מטרה | פונקציות ומחלקות עיקריות | מה מושג |
|---|---|---|---|
| `utils/time_utils.py` | זמנים | `parse_time()`: ממיר ל-UTC ומבין גם `Z` וגם `+02:00`. `to_iso_z()` | **אף פונקציה לא משתמשת בשעון המחשב** |
| `engine/models.py` | שפה משותפת | `Event`, `Finding` (kind, category, weight, components, event_ids, trigger_event_ids), `Cluster`, `ContextItem`, `make_finding()` | כל המנועים מחזירים ממצאים באותו מבנה |
| `services/event_utils.py` | עזר משותף | `find_burst()`: חלון זמן נע שמחפש "N אירועים בתוך X שניות". `destination_of()`, `is_error_event()` | כל הספים מחושבים באותה דרך |
| `services/component_graph.py` | גרף הרכיבים (NetworkX) | `is_expected_link()`, `is_authorized()`, `neighbors()`, `dependents()`, `component_by_ip()` | "רכיבים קשורים": למשל prio-01 תלוי ב-tc-01 |
| `services/rule_loader.py` | טעינת חוקים | `RuleSet`: בודק שדות חובה, rule_id כפול והפניות לחוקים | חוק שבור מתגלה כבר בהפעלת השרת |
| `services/event_intake.py` | שער כניסה | `prepare()` ו-`IntakeReport` | 🛡️ אירוע פגום נפסל בלי להפיל את הבקשה. כפילויות מוסרות. אירוע לא מוכר נשמר |
| `services/baseline_manager.py` | Baseline | `Baseline` (קריאה בלבד), `evaluate_metric()` (z-score או יחס), `learn_baseline()` ופקודת CLI | 🧠 "למידה" של התנהגות רגילה |
| `services/event_collector.py` | **איסוף כל המידע על רכיב** | `EventIndex.collect(["tc-01"])` מחזיר אירועים ישירים, אירועים כ-actor, כיעד, של שכנים, עם אותו IP, עם אותו משתמש, ודיווחים חיצוניים | 🔗 הניתוח מתרחב לרכיבים קשורים ולא נעצר במזהה הרכיב |

**בדיקה:** `pytest tests/test_intake.py -v`. כוללת בקשה ריקה, שדות חסרים, זמן לא תקין, סדר הפוך, כפילויות, אזור זמן, ו-5,000 אירועים.

---

## שלב 5: מנגנון 1, תנועה רוחבית (`engine/lateral_movement.py`)

| בדיקה | מה מזהה | סוג הממצא |
|---|---|---|
| `new_destination` | רכיב מתקשר עם יעד שלא מופיע ב-depends_on ולא בהיסטוריה (+ בונוס על מעבר zone) | suspicious. **לבד זו לא מתקפה** |
| `sensitive_access` | גישה ל-mgmt-01, tc-01 או prio-01 בלי הרשאה | attack_indicator |
| `denied_access` | 3 ניסיונות גישה חסומים ומעלה | attack_indicator |
| `fan_out` | 4 יעדים שונים ומעלה בתוך 2 דקות (כולל סריקת IP) | suspicious |
| `port_scan` | 10 פורטים שונים ומעלה לאותו יעד בתוך דקה | attack_indicator |
| `lateral_chain` | רצף מצלמה ← שרת ← רמזור, כשלפחות קפיצה אחת חשודה | attack_indicator |

**ההבחנה בין תקשורת חדשה ולגיטימית לבין תנועה רוחבית:** תקשורת שמופיעה ב-`depends_on` או בהיסטוריה (`known_links`) לא מסומנת בכלל. רצף של תקשורת רגילה בפורט 443 לא מסומן. **בדיקה:** `pytest tests/test_lateral_movement.py -v`.

## שלב 6: מנגנון 3, חריגות (`engine/anomaly_detection.py`)

הבדיקות: נפח תקשורת, תדירות התחברויות, מספר יעדים, קצב שגיאות (כל אלה מול ה-baseline), קצב דיווח גבוה, ערך חיישן מחוץ לטווח, ערך הגדרה מחוץ לטווח (green_sec=2), פורט חדש, שעות לא שגרתיות, ופקודה לא אופיינית.
כל הממצאים כאן מסוג `anomaly`, ו**לעולם לא הופכים לבד ל-attack**. **בדיקה:** `pytest tests/test_anomaly_detection.py -v`. הבדיקה כוללת גם z-score אמיתי וגם למידת baseline.

## שלב 7: תקלות (`engine/fault_detection.py`)

הבדיקות: רכיב down או degraded, סוללה חלשה, נתון לא תקין, 3 שגיאות בתוך 5 דקות, אותה תקלה חוזרת, רכיב שלא מגיב (timeouts), רכיב ששתק יותר מ-interval × factor, ותקלה משותפת שנובעת מרכיב אב (fault ולא attack).
**החריג:** רכיב שנופל אחרי שינוי מ-actor לא מורשה מסווג כ-attack_indicator. **בדיקה:** `pytest tests/test_fault_detection.py -v`.

## שלב 8: מנגנון 2, קורלציה (`engine/correlation_engine.py`)

1. **חוקי אירועים** (מתוך YAML): `brute_force`, ואחריו `login_after_failures`, ואחריו `communication_after_suspicious_login` ו-`privileged_action_after_suspicious_login`. בנוסף `actor_multi_component_changes` ו-`privilege_change`. חוק מסוג `sequence` יכול להתחיל מתוצאה של חוק אחר, וכך החוקים משתפים מידע.
2. **חוקי ממצאים:** `multiple_anomalies` (כמה חריגות באותו רכיב) ו-`compromise_then_lateral` (התחברות חשודה ואחריה תנועה רוחבית).
3. **Clusters:** ממצאים שחולקים רכיב, actor או אירוע מקובצים לאירוע מועמד אחד. תקלה מצטרפת לאירוע חשוד רק אם קרתה באותו רכיב **ואחרי** הפעילות החשודה. כך הסוללה של pk-01 לא מתערבבת עם המתקפה.

**בדיקה:** `pytest tests/test_correlation.py -v`. כוללת אירועים לא קשורים שאסור לחבר, שני חוקים על אותו רכיב, ובידוד בין בקשות.

## שלב 9: הקשר חיצוני (`engine/context_analyzer.py`)

| תפקיד | דוגמה | השפעה |
|---|---|---|
| explanation | העירייה מדווחת על עבודות בכביש | מחליש חשד "רך". **לא מבטל** ראיות לפריצה |
| corroboration | המשטרה: "השלט מראה כביש סגור אבל הכביש פתוח" | מחזק רק אם כבר יש אינדיקטור התקפי |
| impact | עומס ב-Waze | מעלה חומרה, לא חשד |
| legitimate | מד"א: בקשת תיעדוף שאושרה | **לעולם לא נספר כראיה** |

**בדיקה:** `pytest tests/test_context_analyzer.py -v`. עבודות בכביש ועומס תנועה לא מזוהים כמתקפה.

## שלב 10: מנגנון 4, החלטה (`engine/decision_engine.py`)

1. ממצאים שחולקים אירוע טריגר נחשבים **ראיה אחת**. למשל 5 כישלונות התחברות יחד עם חריגת תדירות התחברויות הם ראיה אחת.
2. ציון: `1 − Π(1 − weight)` (Noisy-OR).
3. **attack** נקבע כשיש לפחות 2 ראיות עצמאיות, אחת מהן התקפית, וציון של 0.6 לפחות, או כשיש אינדיקטור חזק מ-0.8. **fault** נקבע כשיש ממצאי תקלה בלי ראיות התקפה. בכל מקרה אחר **normal**, עם `needs_review` אם יש חשד חלש.
4. `confidence` (כמה בטוחים) נפרד מ-`severity` (כמה זה חמור: low, medium, high או critical).
5. כשחסרים נתונים, הביטחון ב-normal יורד. **אין נתונים ≠ הוכחה שהכל תקין.**

**בדיקה:** `pytest tests/test_decision_engine.py -v`. מכסה את כל השורות בטבלת הסיווג שבפרומפט.

## שלב 11: חיבור הכל

| נתיב | מטרה |
|---|---|
| `services/evidence_builder.py` | מנסח את ה-reason בעברית, את רשימת הראיות, את רצף האירועים ואת הרכיבים הקשורים, ובונה את שתי התשובות. **אין כאן החלטות ואין המצאת ראיות** |
| `engine/detection_engine.py` | `analyze()`: קליטה, ארבעת המנועים, חוקי ממצאים, Clusters, הקשר חיצוני, החלטה ותשובה. `detection_id` נוצר מ-hash של החלון והאירועים, בלי מונה גלובלי |

## שלב 12: API

| נתיב | מטרה |
|---|---|
| `api/schemas.py` | `DetectRequest`, `Detection` (`extra='forbid'`, כך שאי אפשר להוסיף שדה לחוזה בטעות) ו-`DetectionReport` |
| `api/routes.py` | שלוש נקודות הכניסה. חלון לא תקין מחזיר 422 |
| `main.py` | `python main.py` מפעיל את השרת על פורט 8003 |

## שלב 13: בדיקות ודמו

```bash
pytest -v                     # כל הבדיקות
python main.py                # השרת
curl -X POST http://localhost:8003/detect -H "Content-Type: application/json" --data @data/sample_events.json
```

---

## מה מוחזר לבקרה בתרחיש הדמו (פלט אמיתי)

### `POST /detect`: החוזה
```json
{
  "detection_id": "det-6450852d",
  "verdict": "attack",
  "confidence": 0.95,
  "components": ["mgmt-01", "tc-01", "vms-01"],
  "evidence": ["evt-000112", "evt-000113", "evt-000114", "evt-000115", "evt-000116",
               "evt-000118", "evt-000121", "evt-000123", "evt-000124", "evt-000130"],
  "reason": "חשד לתקיפה (critical): התחברות מוצלחת ל-mgmt-01 אחרי 5 כישלונות; אחרי ההתחברות החשודה, mgmt-01 תקשר עם tc-01; אחרי ההתחברות החשודה, mgmt-01 ביצע שינויים ב-tc-01, vms-01. נקודת כניסה אפשרית: mgmt-01. חיזוק חיצוני: דיווח police שסותר את מה שהמערכת מציגה ... לא נספר כראיה: בקשת תיעדוף של mda ב-tc-01 – פעילות חירום תקינה. בנוסף, אירוע נפרד: תקלה טכנית ב-pk-01: סוללה חלשה 7% (evt-000101)."
}
```

### `POST /detect/analysis`: הדוח המלא (מקוצר. המלא נמצא ב-`docs/demo_output.json`)
```json
{
  "verdict": "attack", "status": "attack_suspected", "severity": "critical", "confidence": 0.95,
  "entry_point": {"component_id": "mgmt-01", "type": "mgmt_server", "certainty": "possible",
                  "reason": "הממצא החשוד המוקדם ביותר: התחברות מוצלחת ל-mgmt-01 אחרי 5 כישלונות"},
  "affected_components": ["mgmt-01", "tc-01", "vms-01"],
  "related_components": [
    {"component_id": "cam-01", "relation": "depends_on", "reason": "תלוי ב-mgmt-01 – עלול להיפגע"},
    {"component_id": "prio-01", "relation": "depends_on", "reason": "תלוי ב-tc-01 – עלול להיפגע (emergency_priority)"}],
  "evidence": [
    {"type": "suspicious_login", "kind": "attack_indicator", "weight": 0.6, "event_ids": ["evt-000112", "...", "evt-000118"]},
    {"type": "communication_after_compromise", "kind": "attack_indicator", "weight": 0.5, "event_ids": ["evt-000121"]},
    {"type": "privileged_action_after_compromise", "kind": "attack_indicator", "weight": 0.7, "event_ids": ["evt-000123", "evt-000124"]},
    {"type": "external_corroboration", "kind": "context", "weight": 0.17, "event_ids": ["evt-000130"]}],
  "external_context": [
    {"event_id": "evt-000130", "source": "police", "role": "corroboration", "counted_as_evidence": true},
    {"event_id": "evt-000131", "source": "mda", "role": "legitimate", "counted_as_evidence": false},
    {"event_id": "evt-000132", "source": "waze", "role": "impact", "counted_as_evidence": false}],
  "other_incidents": [{"verdict": "fault", "components": ["pk-01"], "event_ids": ["evt-000101"]}],
  "attack_sequence": ["10:05:00–10:05:32 חמישה כישלונות", "10:05:40 LOGIN", "10:06:30 mgmt-01→tc-01:22",
                      "10:07:01 green_sec 30→2", "10:07:20 'כביש סגור' על vms-01"],
  "recommended_next_step": "investigation"
}
```

---

## בעיות פתוחות מול הצוותים
1. **`/detect/analysis`**: צריך להחליט אם הבקרה, הפרונט או המחקר ישתמשו בו. החוזה עצמו לא השתנה.
2. **דיווחי עבודות של העירייה**: איזה event_type ואילו שדות ה-Parser ישלח? (הפרטים ב-`parser_field_requests.md`)
3. **מיפוי מיקום לרכיב**: דיווחי משטרה ו-Waze מגיעים עם `location` או `street`. אם ה-Parser לא ממפה אותם ל-`component_id`, הקישור נעשה רק לפי זמן, עם משקל חלקי.
4. **heartbeat**: `faults.yaml → assume_periodic_reporting` מוגדר כרגע `false`. אם ה-Generator ישלח heartbeat, אפשר לשנות ל-`true`.
5. **baseline אמיתי**: להריץ `learn` על חלונות תקינים מה-Generator.
