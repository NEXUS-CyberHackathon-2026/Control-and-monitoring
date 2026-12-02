# NEXUS SOC – Frontend

ממשק SOC לאנליסטים (React + Vite, עברית RTL, כהה). מציג נתונים אמיתיים בלבד מהבקרה (Control) ומה-Parser.

## הרצה
```bash
# 1. ה-Backend (מתיקיית השורש): כל השירותים בפורטים שלא מתנגשים
python scripts/dev_stack.py
# 2. נתונים: המחולל בזמן אמת, או הזרמה מואצת של סימולציה
python scripts/dev_stack.py --gen            # (במקום שלב 1) כולל המחולל
python scripts/replay_to_control.py --minutes 20 --rate 6
# 3. הממשק
cd frontend && npm install && npm run dev    # http://localhost:5173
```
ה-Vite proxy מעביר את `/ctrl` לבקרה (REST + WebSocket) ואת `/parser` ל-Parser, ולכן השירותים לא צריכים CORS.
כדי לשנות יעדים: `NEXUS_CONTROL_URL` / `NEXUS_PARSER_URL` ב-`.env.local`.

**מצב הדגמה:** `?demo=1` בלבד, עם פס DEMO בולט. הממשק הישן ונתוני הדמו נמצאים ב-`src/demo/` ונטענים בנפרד. ברירת המחדל תמיד נתונים אמיתיים, ואין נפילה שקטה לדמו.

## מסכים
| מסך | מקור הנתונים |
|---|---|
| תמונת מצב | `/stats`, `/components`, `/incidents` (Control) · `/analytics/volume`, `/analytics/overview` (Parser) |
| ניטור חי | WebSocket `event` + `detection` (קישור לפי `trigger_event_id`) · פאנל אירוע: `GET /events/{id}` |
| מרכז התראות | אירועי אבטחה מקובצים (Control) · חריגות סטטיסטיות `/analytics/anomalies` (Parser). סימון "נקרא" נשמר ב-localStorage |
| חקירת אירועים | `/incidents/{id}`, `/incidents/{id}/detections` (יומן קיבוץ), `/detections/{id}/analysis` (RF, IF, חוקים, fusion) |
| אנליטיקה | Parser: EWMA control charts, קצבים, MB לחו"ל, heatmap, גרף תקשורת, חריגות → זמן ואירוע |
| תגובה והתאוששות | `/incidents/{id}/options`, `/recovery`, `/actions` – **קריאה בלבד**, אין ביצוע פעולות |
| תהליך הזיהוי | כל שלבי העיבוד של אירוע אחד, מתוך מה שנשמר בפועל לכל שלב |

## ארכיטקטורה
```
src/api/      http, controlApi, parserApi, controlSocket (WS + backoff)
src/store/    socReducer (טהור), sync (השלמה ב-REST), SocDataProvider, AnomalyProvider, selectors
src/domain/   לוגיקה בלי React: labels, status, alerts, decision, pipeline, response, time, format
src/hooks/    useHashRoute, useConnectionStatus, usePolling, useAlerts, useIncidentDetail
src/components/soc/  UI משותף, wrappers ל-Recharts, EventDrawer, DecisionPanel, CommGraph
src/pages/    7 המסכים
```
**זמן אמת:** חיבור WebSocket יחיד לבקרה. ההודעות נאספות ומעודכנות פעם ב-250ms.

**ניתוק וחיבור מחדש:** אחרי כל חיבור מחדש מתבצעת השלמה ב-REST מסוף הרצף הרציף של `seq`, כך שאין חורים ואין כפילויות.
- כפילויות נמנעות לפי `event_id`, `detection_id` ו-`incident_id`.
- אם הבקרה הופעלה מחדש (`latest_seq` ירד), המטמון מתאפס, והמסך מציג הודעה על כך.

**זיכרון:** נשמרים 5,000 האירועים וה-5,000 הזיהויים האחרונים. הסכומים הכוללים מגיעים מ-`/stats`.

## בדיקות
```bash
npm test                    # reducer + סמן ההשלמה (node --test, בלי תלויות)
npm run lint
npm run test:integration    # מול בקרה רצה: WS → ניתוק → חיבור מחדש → בדיקה שאין חורים או כפילויות
```
