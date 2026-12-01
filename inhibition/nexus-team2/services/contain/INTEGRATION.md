# Contain – ממשקים לחיבור: AI, בקרה ומחולל

מצב: הקוד של הבלימה גמור ונבדק, אבל **האינטגרציה עם הצוותים האחרים עוד לא בוצעה**. כל מה שמסומן "לתאם" עדיין פתוח.

## 1. ממשק ה-AI (צוות 2)

ה-AI **לא יוצר חלופות** ולא משנה חישובים. הוא מקבל את החלופות שהאלגוריתם כבר חישב, ויכול רק:
- לשנות את סדר הדירוג;
- לבחור המלצה אחת או לא לבחור אף אחת;
- להוסיף הסבר קצר. ההסבר מצורף ל-`reason` אחרי `AI:`, לא מחליף את העובדות, ונחתך אחרי 300 תווים.

```python
class AIAdvisor(Protocol):
    def advise(self, request: dict[str, Any]) -> dict[str, Any]: ...
```

**חיבור:** `ContainService(..., ai_advisor=advisor)`.

**Timeout:** השירות מחכה לתשובה לכל היותר `policy.ai_timeout_sec` (3 שניות), ואז משתמש בדירוג של החוקים. זו מגבלה על **ההמתנה** בלבד: הקריאה ל-`advise` ממשיכה לרוץ ברקע עד שתסתיים. לכן המתאם של צוות 2 צריך להגדיר גם timeout משלו לקריאה למודל, למשל timeout של HTTP.

### קלט (תרחיש הדמו, 2 מתוך 8 חלופות)

```json
{
  "incident_id": "inc-001",
  "investigation_complete": true,
  "attack_type": "compromised_admin_account",
  "severity": "high",
  "entry_point": "mgmt-01",
  "affected_components": ["tc-01", "vms-01"],
  "summary": "תוקף השתלט על חשבון ניהול ושינה הגדרות ברמזור ובשלט",
  "rule_based": {"ranking": ["opt-2", "opt-7", "opt-8", "opt-4", "opt-1", "opt-3", "opt-6", "opt-5"],
                 "recommended": "opt-2"},
  "options": [
    {"option_id": "opt-2", "action": "reset_credentials", "target": "mgmt-01",
     "stops_threat": "partial", "risk": "low", "service_impact": [],
     "may_recommend": true, "reason": "איפוס הרשאות mgmt-01 · ..."},
    {"option_id": "opt-1", "action": "isolate", "target": "mgmt-01",
     "stops_threat": "partial", "risk": "medium",
     "service_impact": ["traffic_flow", "video_monitoring", "road_info"],
     "may_recommend": true, "reason": "בידוד mgmt-01 · ... · לא full כי: ... טרם אושרה ..."}
  ]
}
```

### פלט

```json
{
  "ranking": ["opt-1", "opt-2", "opt-7", "opt-8", "opt-4", "opt-3", "opt-6", "opt-5"],
  "recommended": "opt-1",
  "explanations": {"opt-1": "מנתק את התוקף; הרמזורים ממשיכים בתוכנית מקומית"}
}
```

### כללי אימות

אם התשובה מפרה אחד מהכללים, היא נדחית כולה, והשירות משתמש בדירוג של החוקים (`RuleBasedRanker`):
- **מפתחות:** מותרים רק `ranking`, `recommended` ו-`explanations`.
- **`ranking`:** כל `option_id` בדיוק פעם אחת. אסור להשמיט, להוסיף או לשכפל.
- **`recommended`:** `null`, או חלופה עם `may_recommend: true` (סיכון לא `high`, `stops_threat` לא `none`, וניתנת לביצוע).
- **עותק של הבקשה:** ה-AI מקבל עותק, כך ששינוי בבקשה לא משפיע על החישוב.
- **כשל:** חריגה, timeout או תשובה לא תקינה מחזירים את הדירוג של החוקים.

אחרי כל חישוב, התוצאה של שלב ה-AI נשמרת ב-`state.ai_status`. הערכים: `disabled`, `applied` או `fallback: <סיבה>`.

אפשר גם להעביר `ranker=` שמממש את `OptionRanker`: `rank(options) -> list` ו-`pick_recommended(ranked) -> option | None`. הוא עובר את אותו אימות, והתוצאה נשמרת ב-`state.ranker_status`.

## 2. אישור וביצוע (ממשק פנימי; השליחה ב-dry_run)

```python
service.receive_approval(approve: dict, source: str, option_version: str | None = None) -> ApprovalRecord
service.get_option_version(incident_id, option_id) -> str
service.prepare_action(incident_id, option_id, mode="approval") -> Action      # לא שולח
service.execute_option(incident_id, option_id, mode="approval") -> ExecutionRecord
service.get_execution(incident_id, action_id) -> ExecutionRecord | None
```

- **`approve`:** בדיוק הגוף של `03_approve.json`.
- **`source`:** חייב להיות ב-`policy.trusted_approval_sources`, שהוא כרגע `{"ctrl"}`. זו בדיקה פנימית בלבד, **לא אימות אבטחתי**.
- **האישור נקשר לגרסת החלופה (fingerprint).** הגרסה משתנה אם `action`, `target`, `risk`, `stops_threat`, `service_impact` או הישימות משתנים. אם חקירה חדשה שינתה אחד מהם, האישור הישן נפסל וצריך אישור חדש.
- **`option_version`:** אם הבקרה מעבירה את הגרסה שהמפעיל ראה, ואותה גרסה כבר השתנתה, האישור נדחה. בלי השדה הזה, האישור נקשר לגרסה הקיימת ברגע שהוא מתקבל.
- **`action_id`:** דטרמיניסטי, `act-<hash(incident, action, target)>`. הוא יציב גם אחרי הפעלה מחדש של השירות.

**מצבי ביצוע** (פנימיים, לא בחוזים):

| מצב | משמעות | שולחים שוב? |
|---|---|---|
| `prepared` | הפעולה נבנתה ולא נשלחה | כן, עם אישור |
| `pending` | בשליחה עכשיו | לא |
| `applied` | המחולל החזיר `applied=true` | לא (מוחזרת התוצאה השמורה) |
| `rejected` | המחולל החזיר `applied=false` | לא |
| `failed` | בטוח שלא הגיע למחולל: אין חיבור, או HTTP 4xx | לא אוטומטית |
| `unknown` | ייתכן שבוצע: timeout אחרי שליחה, 5xx, תשובה לא קריאה או לא תואמת | **לא** (אין retry) |
| `dry_run` | לא נשלח, כי GenClient במצב `dry_run` | לא |

**הגנה מכפילות:** נעילה בזיכרון מבטיחה שגם שתי קריאות מקבילות ישלחו את הפעולה פעם אחת בלבד. **אבל אין הבטחת exactly-once.** אם השירות קורס באמצע השליחה, הרשומות נמחקות, ושליחה חוזרת אחרי אישור מחדש אפשרית. מניעת ביצוע כפול במקרה כזה דורשת שהמחולל יזהה כפילות לפי `action_id` (G7), או שמירה של הרשומות בדיסק. שמירת מצב מקומית לדמו מומשה (סעיף 6); אידמפוטנטיות במחולל אמיתי עדיין לא אושרה.

**לתאם עם הבקרה:**
- איך האישור מגיע לבלימה. קיים endpoint ניסיוני להדמיה בלבד, המתואר בהמשך.
- האם הבקרה מעבירה `option_version`.
- איך מאמתים שהקריאה באמת הגיעה מהבקרה (רשת או טוקן).
- האם וכיצד מאפשרים retry במצבים `failed` ו-`unknown`.

## 3. הנחות שדורשות אישור של צוות המחולל

| # | הנחה | איפה | מה קורה עד לאישור |
|---|---|---|---|
| G1 | `local_fixed_plan` ו-`manual_from_dispatch` הם תפקוד חלקי; `blank` ו-`none` הם תפקוד אפס | `fallback_outcome` | בשימוש כמו שהוא |
| G2 | רק `isolate` ו-`shutdown` מנתקים את התלויים | `action_effect` | בשימוש כמו שהוא |
| G3 | `reset_credentials`, `restore_config` ו-`block_ip` לא משנים מצב שירות | `action_effect` | בשימוש כמו שהוא |
| G4 | איזה `new_status` חוזר לכל פעולה | `models.ActionResult` | מקבלים כל ערך חוקי |
| G5 | בידוד נקודת הכניסה מנתק את התוקף לגמרי | `full_stop_model_approved=False` | **אין `full`. בדמו מומלץ `reset_credentials` ולא `isolate`** |
| G6 | איך מעבירים את כתובת ה-IP בפעולת `block_ip` (אין שדה כזה ב-`08_action.json`) | `non_executable_actions` | `block_ip` מוצג, אבל לא מומלץ ולא ניתן לביצוע |
| G7 | המחולל מזהה כפילות לפי `action_id` | — | אין הבטחת exactly-once אחרי קריסה |

**כשצוות המחולל מאשר את G5:** משנים ל-`ContainPolicy(full_stop_model_approved=True)`. הבידוד של `mgmt-01` חוזר להיות `full`, והוא שוב החלופה המומלצת בדמו.

**סתירה ידועה:** בדוגמה `07_options.json`, לבידוד `mgmt-01` יש סיכון `low` ו-`service_impact` ריק. לפי G1 יוצא `medium`.

## 4. ייחוס כתובת IP

כתובת נחשבת כתובת המקור של התוקף רק כשכל התנאים מתקיימים:
- המשפט מדבר על התוקף.
- ממש לפני הכתובת יש סימון מקור מפורש, למשל "מכתובת", "מ-" או "source".
- לפני הכתובת אין סימון של יעד, קורבן או גורם לגיטימי.
- הכתובת תקינה, לא שייכת לרכיב עירוני, ולא שמורה (loopback, multicast וכו').
- בכל המשפטים על התוקף באירוע יש בדיוק כתובת אפשרית אחת.

כל הכללים נמצאים ב-`policy.py`.

## 5. מתאם Gemini (צוות 2)

`create_app` מחבר את `GeminiAdvisor` כאשר `NEXUS_AI_ENABLED=1` ומוגדרים `GEMINI_API_KEY` ו-`NEXUS_AI_MODEL`. אחרת נשארים עם החוקים. במצב AI פעיל זמן ההמתנה הוא 12 שניות במקום 3. אין קריאות למודל אמיתי בבדיקות. הפעלה מול מודל זמין דורשת מפתח והרשאה לשיתוף נתוני הסימולציה. ראו README. אין שינוי במנגנון ביצוע הפעולות.

## ממשק אישור HTTP מוצע (הדגמה בלבד)

מגדירים `NEXUS_APPROVAL_TOKEN` ו-`GEN_DRY_RUN=1` לפני הפעלת השרת. ללא טוקן או כאשר dry_run כבוי, הממשק מחזיר 503. אין שליחה למחולל מממשק זה.

- `GET /contain/{incident_id}/options/{option_id}/version` עם `X-Approval-Token`: מחזיר `option_version`.
- `POST /contain/approve`: גוף `03_approve.json`, כותרות `X-Approval-Token` ו-`X-Option-Version`. מחזיר `action`, `status`, `result` (null בהדמיה).
- 401: טוקן שגוי; 409: אישור נדחה (כולל גרסה ישנה או פעולה שכבר נשלחה); 422: קלט חסר/שגוי.
- הבקרה צריכה לשמור את גרסת החלופה בעת הצגתה למפעיל ולא לקרוא גרסה חדשה בעת האישור. קריאת הגרסה הנפרדת אינה מבטיחה צילום מצב אטומי עם רשימת החלופות; יש לתאם פתרון לכך לפני חיבור אמיתי.
- זהו ממשק ניסיוני בלבד. יש לתאם אימות, חוזה תשובה, העברת גרסה ואידמפוטנטיות לפני הפעלה אמיתית. הטוקן אינו מאמת את זהות המפעיל.

## 6. שמירת מצב מקומית לדמו (SQLite)

- `python -m services.contain` עם `GEN_DRY_RUN=1` יוצר `data/contain-demo.sqlite3` בשורש הפרויקט. אפשר לבחור נתיב אחר עם `NEXUS_CONTAIN_DB`. אין צורך בהתקנת ספרייה.
- נשמרת תמונת מצב אחרונה לכל אירוע: ממצאים, חקירה, מזהי חלופות, פלט חלופות, אישורים אחרונים ורשומות ביצוע. זה אינו יומן audit בלתי ניתן לשינוי.
- `pending` נשמר לפני ביצוע ההדמיה, ותוצאה נשמרת אחריו. אחרי אתחול, `pending` משוחזר כ-`unknown`; אין ניסיון חוזר אוטומטי.
- לאחר אתחול יש לשלוח חקירה או ממצא מחדש כדי לחשב חלופות לפי המדיניות הנוכחית. אישור שלא בוצע אינו תקף בסשן חדש. מזהי חלופות ורשומות הביצוע נשמרים. אישור חוזר לאותה פעולה שכבר בוצעה בהדמיה נדחה ב-409.
- במצב שמירה מתמשכת, ביצוע אמיתי חסום. תומכים בתהליך שרת יחיד לכל DB. מנגנון revision מונע דריסת תמונת מצב מעותק מיושן; כשל שמירה מחזיר 503 וחוסם המשך עבודה עד בירור ואתחול.
- הבדיקות משתמשות במסד נתונים זמני, או בזיכרון בלבד, ואינן משנות את מסד הדמו. `create_app(db_path=...)` מאפשר להגדיר נתיב מפורש.
- אין למחוק או לאפס DB פעיל כדי לעקוף מניעת כפילות. לדמו נפרד משתמשים בנתיב חדש רק לאחר עצירת השרת. יש לשמור על הרשאות הקובץ; אין להעלות נתוני אירועים או טוקנים למאגר קוד.
- אין הבטחת exactly-once מול מחולל אמיתי: G7, אימות הבקרה, חוזי ביצוע והעברת גרסה אטומית נשארים לשלב האינטגרציה.
