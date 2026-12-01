# בקשת שדות לצוות ה-Parser – רכיב Detection (`detect`)

**גרסה:** טיוטה 1 · 2026-12-01
**סטטוס:** ממתין לאישור צוות Detection, ואחר כך יישלח לצוות Parser (צוות 3)
**מגיש:** צוות Detection

---

## 1. רקע

החוזה המשותף של EVENT מגדיר את `details` רק עבור `CONFIG_CHANGE` (`param`, `old`, `new`).
חלק מהזיהויים של Detection צריכים מידע נוסף בתוך `details`.

**אנחנו לא משנים את החוזה.** כל השדות שמבוקשים כאן יופיעו **רק בתוך `details`**, והשדות העליונים
(`event_id`, `time`, `source`, `component_id`, `event_type`, `actor`) נשארים בדיוק כמו שהם.

כל מנוע ב-Detection יעבוד גם בלי השדות האלה. כשחסר שדה, הזיהוי שתלוי בו לא יתבצע,
וה-`reason` בתשובה יציין מה לא נבדק.

### כללים כלליים שאנחנו מבקשים

| כלל | הסבר |
|---|---|
| שמות ב-snake_case | `dst_port`, ולא `dstPort` או `DstPort` |
| מספרים כמספרים | `"dst_port": 443`, ולא `"dst_port": "443"` |
| ערך לא ידוע = `null` | עדיף על השמטת השדה או מחרוזת ריקה |
| יחידות קבועות | בתים, אחוזים ושניות, כפי שמפורט בכל שדה |
| ערכי enum באותיות קטנות | `"down"`, ולא `"DOWN"` |
| בלי תוויות אמת | אף שדה לא יכיל normal/fault/attack (הן נשמרות רק ב-labels.jsonl) |

---

## 2. סיכום עדיפויות

| event_type | שדות מבוקשים ב-details | עדיפות |
|---|---|---|
| `HEALTH` | `battery`, `metric`, `value` | **חובה לדמו** (battery) / חשוב (metric, value) |
| `STATUS` | `status`, `error_code`, `error_count` | **חובה לדמו** (status) / חשוב (השאר) |
| `CONFIG_CHANGE` | `param`, `old`, `new` (קיימים בחוזה) | **חובה לדמו**, כבר קיים |
| `LOGIN` / `LOGIN_FAILED` | `user`, `src_ip` | חשוב |
| `CONTENT_CHANGE` | `old_text`, `new_text` | חשוב |
| `NETWORK` | `dst_component`, `dst_ip`, `dst_port`, `protocol`, `result`, `bytes_sent`, `bytes_received` | חשוב |
| `TRAFFIC_ALERT` | `alert_type` | רצוי |
| `POLICE_REPORT` | `report_type` | רצוי |
| `PRIORITY_REQUEST` | `vehicle_id`, `request_status` | רצוי |

**חובה לדמו** = בלי השדה, תרחיש הדמו לא יזוהה נכון.
**חשוב** = זיהוי מרכזי ייפגע.
**רצוי** = משפר את דיוק ההסבר וההצלבה.

---

## 3. פירוט לפי event_type

### 3.1 `NETWORK` (source: `city_system`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `dst_component` | string \| null | `component_id` מתוך assets.json, או `null` אם היעד לא ממופה | חשוב |
| `dst_ip` | string \| null | IPv4, לדוגמה `"10.0.1.20"` | חשוב |
| `dst_port` | int \| null | 1–65535 | חשוב |
| `protocol` | string \| null | `"tcp"`, `"udp"`, `"icmp"` | חשוב |
| `result` | string \| null | `"allowed"`, `"denied"`, `"timeout"`, `"reset"` | חשוב |
| `bytes_sent` | int \| null | בתים, ≥ 0 | חשוב |
| `bytes_received` | int \| null | בתים, ≥ 0 | חשוב |

**הנחה:** מקור התקשורת הוא `component_id` של האירוע (ו/או `actor`).

```json
{
  "event_id": "evt-000201",
  "time": "2026-12-01T10:06:12Z",
  "source": "city_system",
  "component_id": "cam-01",
  "event_type": "NETWORK",
  "actor": "cam-01",
  "details": {
    "dst_component": "mgmt-01",
    "dst_ip": "10.0.0.5",
    "dst_port": 22,
    "protocol": "tcp",
    "result": "allowed",
    "bytes_sent": 4810,
    "bytes_received": 1290
  }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| יעד תקשורת חדש (לא ב-depends_on) – `dst_component` / `dst_ip` | לא נדע לאן התקשורת הלכה. אין זיהוי יעד חדש, מעבר בין zones, או רצף cam-01 → mgmt-01 → tc-01 |
| ריבוי יעדים (4+ יעדים בתוך 2 דקות) – `dst_component` / `dst_ip` | לא יזוהה |
| מעבר בין zones – `dst_component` | לא יזוהה (את ה-zone אפשר להסיק רק מ-component_id) |
| סריקת פורטים (10+ פורטים בתוך דקה) – `dst_port` + יעד | לא תזוהה |
| ניסיונות גישה שנחסמו – `result` | נספור רק את כמות האירועים, בלי להבחין בין הצלחה לחסימה |
| נפח תקשורת חריג – `bytes_sent`, `bytes_received` | אין בדיקת נפח. נשאר רק מספר אירועי NETWORK |

---

### 3.2 `LOGIN` / `LOGIN_FAILED` (source: `city_system`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `user` | string \| null | שם המשתמש שניסה להתחבר, לדוגמה `"admin"` | חשוב |
| `src_ip` | string \| null | IPv4 שממנו הגיע הניסיון | חשוב |

```json
{
  "event_id": "evt-000114",
  "time": "2026-12-01T10:05:03Z",
  "source": "city_system",
  "component_id": "mgmt-01",
  "event_type": "LOGIN_FAILED",
  "actor": null,
  "details": { "user": "admin", "src_ip": "192.168.50.77" }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| 5+ כישלונות בתוך 5 דקות, קיבוץ לפי `component_id` + `user` | הקיבוץ יהיה לפי `component_id` בלבד. עדיין עובד בדמו, אבל עלול לחבר משתמשים שונים |
| התחברות מוצלחת אחרי כישלונות של **אותו** משתמש | נחבר לפי רכיב בלבד, והביטחון יהיה נמוך יותר |
| מקור התחברות חדש (`src_ip` שלא ב-Baseline) | לא ייבדק |
| תדירות התחברויות חריגה | עובד גם בלי השדות (סופרים אירועים לפי רכיב) |

---

### 3.3 `CONFIG_CHANGE` (source: `city_system`) – קיים בחוזה

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `param` | string | שם הפרמטר, לדוגמה `"green_sec"` | **חובה לדמו** (קיים) |
| `old` | number \| string \| null | הערך הקודם, ביחידות של הפרמטר | **חובה לדמו** (קיים) |
| `new` | number \| string \| null | הערך החדש | **חובה לדמו** (קיים) |

```json
{
  "event_id": "evt-000123",
  "time": "2026-12-01T10:07:01Z",
  "source": "city_system",
  "component_id": "tc-01",
  "event_type": "CONFIG_CHANGE",
  "actor": "mgmt-01",
  "details": { "param": "green_sec", "old": 30, "new": 2 }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| שינוי מ-actor לא מורשה – `actor` (שדה עליון) | אם `actor` הוא `null`, אי אפשר לבדוק הרשאה. השינוי יסומן כ"לא ידוע" |
| ערך חדש חריג (למשל ירוק של 2 שניות) – `new` מול טווח ב-baseline.json | לא ייבדק. השינוי עצמו עדיין ייחשב ראיה |
| רכיב נופל אחרי CONFIG_CHANGE → attack_indicator | עובד מ-`event_type`, `component_id` ו-`time` |

---

### 3.4 `STATUS` (source: `city_system`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `status` | string | `"up"`, `"down"`, `"degraded"`, `"error"` | **חובה לדמו** |
| `error_code` | string \| null | קוד שגיאה של היצרן, לדוגמה `"E_LAMP_FAIL"` | חשוב |
| `error_count` | int \| null | מספר שגיאות מאז הדיווח הקודם, ≥ 0 | חשוב |

```json
{
  "event_id": "evt-000090",
  "time": "2026-12-01T10:02:30Z",
  "source": "city_system",
  "component_id": "cam-01",
  "event_type": "STATUS",
  "actor": null,
  "details": { "status": "down", "error_code": "E_NO_SIGNAL", "error_count": 3 }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| רכיב מדווח down → fault | **לא יזוהה.** נשאר רק זיהוי שתיקה, שתלוי ב-heartbeat (שאלה פתוחה 1) |
| שגיאות חוזרות (3+ בתוך 5 דקות) – `error_code`, `error_count` | נספור אירועי STATUS בלבד, בלי סוג התקלה |
| תקלה חוזרת מאותו סוג – `error_code` | לא נבחין בין סוגי תקלות |
| תקלה משותפת לפי depends_on – `status` | לא נזהה נפילה של רכיב האב |

---

### 3.5 `HEALTH` (source: `city_system`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `battery` | int \| null | אחוזים, 0–100 | **חובה לדמו** |
| `metric` | string \| null | שם המדד, לדוגמה `"occupancy"`, `"cpu_pct"`, `"temperature_c"` | חשוב |
| `value` | number \| null | ערך המדד, ביחידות שבשם המדד | חשוב |
| `status` | string \| null | כמו ב-STATUS | רצוי |

```json
{
  "event_id": "evt-000101",
  "time": "2026-12-01T10:00:00Z",
  "source": "city_system",
  "component_id": "pk-01",
  "event_type": "HEALTH",
  "actor": null,
  "details": { "battery": 7, "metric": "occupancy", "value": 1 }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| סוללה חלשה ב-pk-01 → fault (תרחיש הדמו, 10:00) – `battery` | **התרחיש לא יזוהה** |
| ערך חיישן מחוץ ל-valid_range – `metric`, `value` | לא ייבדק |
| קצב דיווח חריג | עובד בלי השדות (סופרים אירועים לאורך זמן) |
| זיהוי רכיב שותק | עובד רק אם HEALTH נשלח באופן תקופתי (שאלה פתוחה 1) |

---

### 3.6 `CONTENT_CHANGE` (source: `city_system`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `old_text` | string \| null | הטקסט הקודם על השלט | חשוב |
| `new_text` | string \| null | הטקסט החדש, לדוגמה `"כביש סגור"` | חשוב |

```json
{
  "event_id": "evt-000124",
  "time": "2026-12-01T10:07:20Z",
  "source": "city_system",
  "component_id": "vms-01",
  "event_type": "CONTENT_CHANGE",
  "actor": "mgmt-01",
  "details": { "old_text": "נסיעה טובה", "new_text": "כביש סגור" }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| שינוי תוכן מאותו actor שפעל על tc-01 (פעולות על כמה רכיבים) | **עובד בלי השדות** (מ-`actor`, `component_id` ו-`time`) |
| הסבר ב-reason ("פורסם 'כביש סגור'") | ה-reason יהיה כללי יותר |
| הצלבה עם דיווחי Waze/משטרה על כביש סגור | ההצלבה תתבסס רק על זמן ורכיב |

---

### 3.7 `TRAFFIC_ALERT` (source: `waze`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `alert_type` | string \| null | `"jam"`, `"road_closed"`, `"accident"`, `"hazard"` | רצוי |

```json
{
  "event_id": "evt-000130",
  "time": "2026-12-01T10:08:05Z",
  "source": "waze",
  "component_id": "tc-01",
  "event_type": "TRAFFIC_ALERT",
  "actor": null,
  "details": { "alert_type": "jam" }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| "מקורות שונים מדווחים על אותו רכיב" | עובד מ-`component_id`. אם הוא `null`, ההצלבה תהיה לפי זמן בלבד, עם משקל נמוך |
| התאמה בין "כביש סגור" על השלט לבין דיווח בפועל | לא ייבדק |

---

### 3.8 `POLICE_REPORT` (source: `police`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `report_type` | string \| null | `"traffic_jam"`, `"signal_malfunction"`, `"accident"`, `"other"` | רצוי |

```json
{
  "event_id": "evt-000131",
  "time": "2026-12-01T10:08:20Z",
  "source": "police",
  "component_id": null,
  "event_type": "POLICE_REPORT",
  "actor": null,
  "details": { "report_type": "signal_malfunction" }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| הצלבת מקורות | עובד לפי זמן (ולפי `component_id` אם קיים) |
| הבחנה בין דיווח על תקלה לדיווח לא קשור | לא תתבצע |

---

### 3.9 `PRIORITY_REQUEST` (source: `mda`)

| שדה | סוג | יחידות / ערכים אפשריים | עדיפות |
|---|---|---|---|
| `vehicle_id` | string \| null | מזהה אמבולנס | רצוי |
| `request_status` | string \| null | `"granted"`, `"denied"`, `"timeout"` | רצוי |

```json
{
  "event_id": "evt-000132",
  "time": "2026-12-01T10:08:40Z",
  "source": "mda",
  "component_id": "prio-01",
  "event_type": "PRIORITY_REQUEST",
  "actor": null,
  "details": { "vehicle_id": "amb-12", "request_status": "denied" }
}
```

| זיהוי שתלוי בשדה | אם השדה חסר |
|---|---|
| בקשת תיעדוף תקינה **לא** נחשבת ראיה למתקפה (דרישת הדמו) | עובד בלי השדות |
| בקשה שנדחתה כי tc-01 שובש (השפעה על שירותי חירום) | לא ייבדק |

---

## 4. שאלות פתוחות לצוותים

| # | שאלה | למי | למה זה חשוב |
|---|---|---|---|
| 1 | האם ה-Generator שולח `HEALTH` או `STATUS` תקופתי (heartbeat)? באיזה קצב לכל סוג רכיב? | Generator | בלי heartbeat אי אפשר לזהות רכיב שותק באופן אמין. נשתמש רק ב-`status=down` מפורש |
| 2 | איך ממופה IP לרכיב? האם ה-Parser ממלא את `dst_component`, או שתישלח טבלת IP → component_id? | Parser | בלי מיפוי, זיהוי תנועה רוחבית יעבוד רק לפי IP |
| 3 | ב-`LOGIN`/`LOGIN_FAILED`, מי מופיע ב-`actor`: המשתמש, הרכיב שממנו התחברו, או `null`? | Parser | קובע לפי מה מחברים "התחברות חשודה ואחריה פעולה" |
| 4 | מי מורשה לבצע `CONFIG_CHANGE` ו-`CONTENT_CHANGE` על כל רכיב? ההנחה שלנו: רק הרכיב שמופיע ב-`depends_on` (mgmt-01). יש גם משתמשים אנושיים מורשים? | צוות ההאקתון / Generator | בסיס לזיהוי "actor לא מורשה" |
| 5 | מה אורך החלון שהבקרה שולחת? (בדוגמה: 5 דקות) | בקרה | עם חלון של 5 דקות לא נוכל לבדוק שתיקה של pk-01, שצריכה 300 × 2 = 600 שניות |
| 6 | האם `event_id` ייחודי בכל המערכת, או רק בתוך חלון? | Parser | הסרת כפילויות מתבססת עליו |
| 7 | האם דיווחים חיצוניים (waze/police/mda) ממופים ל-`component_id`, או מגיעים בדרך כלל עם `null`? | Parser | קובע את משקל ההצלבה בין מקורות |
| 8 | האם אפשר לקבל קובץ של כמה שעות פעילות **תקינה** מה-Generator, כדי לבנות `baseline.json` אמיתי? | Generator | בלי זה, ה-z-score יתבסס על ערכים שהערכנו ידנית |
| 9 | האם יהיה קובץ 02_event.json בגרסה שונה מהמסמך? | צוות ההאקתון | אם כן, נעבוד לפיו ונעדכן את המסמך הזה |
| 10 | איך יגיעו דיווחי העירייה על עבודות בכביש ותחזוקה מתוכננת? מציעים `event_type: MAINTENANCE` או `details.report_type: "road_work"` | Parser | בלי זה אי אפשר להבחין בין שינוי מתוכנן לשינוי חשוד (rules/context.yaml) |
| 11 | באילו שדות יגיע הטקסט של דיווח המשטרה (`text`?) ו-`location`? | Parser | זיהוי דיווח שסותר את מה שהשלט מציג |

---

## 5. היסטוריית שינויים

| גרסה | תאריך | שינוי |
|---|---|---|
| טיוטה 1 | 2026-12-01 | גרסה ראשונה |
| טיוטה 2 | 2026-12-01 | שאלות 10–11: דיווחי עבודות של העירייה וטקסט מהמשטרה. מיפוי IP קיים ב-assets.json (שדה ip) |
