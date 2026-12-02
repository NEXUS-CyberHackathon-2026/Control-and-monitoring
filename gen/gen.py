"""NEXUS gen — מחולל נתונים.
פעילות רגילה + תקלות רקע + תרחיש תקיפה + labels + POST /gen/action + GET /health.
הרצה: python gen.py
"""
import json
import random
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI

# ===== הגדרות =====
SEND = True                                # True = שליחה לבקרה, False = הדפסה למסך (בדיקה בלי בקרה)
CTRL_URL = "http://localhost:8000/ingest"   # כתובת הבקרה
GEN_PORT = 8001                             # הפורט של המחולל (לשם הבלימה שולחת /gen/action)
TICK_SEC = 1                                # כל כמה שניות נשלח batch
ATTACK_START_SEC = 5                       # התקיפה מתחילה 5 שניות אחרי ההפעלה, כדי שבדמו יקרה משהו מהר (בתרחיש המלא: 300)
ATTACK_GAP_SEC = 10                        # מרווח בין שלבי התקיפה: התחברות → שינוי ברמזור ובשלט → דיווחים (בתרחיש המלא: 60)
ATTACKER_IP = "185.220.101.7"               # IP חיצוני של התוקף
LABELS_FILE = Path(__file__).parent / "labels.jsonl"   # התשובה הנכונה לכל רשומה — רק למדידה

ASSETS = json.loads((Path(__file__).parent / "assets.json").read_text(encoding="utf-8"))
IDS = [a["component_id"] for a in ASSETS]

# מצב הרכיבים המדומים — משתנה ע"י התקלות, התקיפה ופעולות הבלימה
STATE = {
    "mgmt-01": {"compromised": False},
    "tc-01":   {"green_sec": 30, "phase": "green", "plan": "normal"},
    "cam-01":  {"fps": 25, "lag_ticks": 0},   # lag_ticks > 0 = באמצע תקלת וידאו
    "vms-01":  {"msg": "DRIVE_SAFE"},
    "pk-01":   {"battery": 20},               # מתחיל נמוך כדי שהתקלה תופיע כבר בהתחלה
    "prio-01": {"ready": True},
}

# סטטוס כל רכיב מבחינת הבלימה: ok / degraded / down / isolated
STATUS = {c: "ok" for c in IDS}
FALLBACK = {a["component_id"]: a.get("fallback") for a in ASSETS}
LOCK = threading.Lock()   # הלולאה והשרת משנים את STATE במקביל


def is_silent(comp):
    """רכיב מבודד או כבוי לא שולח לוגים."""
    return STATUS.get(comp) in ("isolated", "down")


def attacker_active():
    return STATE["mgmt-01"]["compromised"] and not is_silent("mgmt-01")


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def now():
    return datetime.now(timezone.utc)


def is_faulty(comp):
    """רכיב בתקלה — הפעילות הרגילה לא מדווחת עליו ok, את הדיווח עושה fault_events."""
    return (comp == "pk-01" and STATE["pk-01"]["battery"] < 15) or \
           (comp == "cam-01" and STATE["cam-01"]["lag_ticks"] > 0)


# ===== בניית רשומות גולמיות (סעיף 1 ב-PDF) =====
def city(comp, event_type, **fields):
    t = now()
    kv = " ".join(f"{k}={v}" for k, v in fields.items())
    return {"source": "city_system", "received_at": iso(t + timedelta(seconds=1)),
            "raw": f"{iso(t)} {comp} {event_type} {kv}".strip()}


def police(location, text):
    t = now()
    return {"source": "police", "received_at": iso(t + timedelta(seconds=10)),
            "raw": {"report_time": iso(t), "location": location, "text": text}}


def mda(ambulance_id, intersection, result="granted"):
    return {"source": "mda", "received_at": iso(now()),
            "raw": {"ambulance_id": ambulance_id, "intersection": intersection,
                    "request": "priority", "result": result}}


def waze(alert_type, street, level, reports):
    return {"source": "waze", "received_at": iso(now()),
            "raw": {"alert_type": alert_type, "street": street, "level": level, "reports": reports}}


# ===== פעילות רגילה =====
def normal_events():
    ev = []
    # כל רכיב שולח HEALTH בערך פעם ב-10 שניות
    for c in IDS:
        if random.random() < 0.1 and not is_faulty(c):
            ev.append(city(c, "HEALTH", status="ok", cpu=random.randint(5, 40)))

    tc = STATE["tc-01"]
    tc["phase"] = "red" if tc["phase"] == "green" else "green"
    ev.append(city("tc-01", "STATUS", phase=tc["phase"], green_sec=tc["green_sec"], plan=tc["plan"]))

    if random.random() < 0.3 and not is_faulty("cam-01"):
        ev.append(city("cam-01", "STATUS", stream="ok", fps=STATE["cam-01"]["fps"]))
    if random.random() < 0.2:
        ev.append(city("vms-01", "STATUS", msg=STATE["vms-01"]["msg"]))
    if random.random() < 0.3:
        ev.append(city("pk-01", "STATUS", occupied=random.choice(["true", "false"]),
                       battery=STATE["pk-01"]["battery"]))
    if random.random() < 0.1:   # prio-01 תלוי ב-tc-01: רמזור כבוי → אין תיעדוף
        ev.append(city("prio-01", "STATUS", ready="false" if is_silent("tc-01") else "true"))
    if random.random() < 0.2:   # תעבורת רשת רגילה מהרכיבים לשרת הניהול
        src = random.choice(["10.1.0.11", "10.2.0.21", "10.3.0.31"])
        ev.append(city("mgmt-01", "NETWORK", src=src, dst="10.0.0.5", bytes=random.randint(200, 2000)))
    if random.random() < 0.03:  # מפעיל מתחבר מהרשת הפנימית
        ev.append(city("mgmt-01", "LOGIN", actor="operator", user="operator", src_ip="10.0.0.20",
                       result="success", after_failures=0))

    # מקורות חיצוניים — דיווחים שגרתיים
    if random.random() < 0.05:
        ev.append(police(random.choice(["צומת הרצל", "רחוב יפו"]), "סיור שגרתי, אין חריגות"))
    if random.random() < 0.03:
        ev.append(mda(f"amb-{random.randint(10, 30)}", "tc-01", "failed" if is_silent("tc-01") else "granted"))
    if random.random() < 0.1:
        ev.append(waze("JAM", random.choice(["הרצל", "יפו"]), random.randint(1, 2), random.randint(1, 4)))
    return ev


# ===== תקלות רקע (לא תקיפה: אין actor, אין שינוי הגדרות) =====
def fault_events():
    ev = []

    # 1. pk-01: סוללה מתרוקנת לאט, מתחת ל-15 → degraded (התרחיש ב-PDF, 10:00)
    pk = STATE["pk-01"]
    if random.random() < 0.2 and pk["battery"] > 3:
        pk["battery"] -= 1
    if is_faulty("pk-01") and random.random() < 0.2:
        ev.append(city("pk-01", "HEALTH", status="degraded", reason="low_battery", battery=pk["battery"]))

    # 2. cam-01: מדי פעם הווידאו נתקע לכמה שניות ואז חוזר
    cam = STATE["cam-01"]
    if cam["lag_ticks"] == 0 and random.random() < 0.01:
        cam["lag_ticks"] = random.randint(3, 6)
    if cam["lag_ticks"] > 0:
        cam["lag_ticks"] -= 1
        ev.append(city("cam-01", "STATUS", stream="lag", fps=random.randint(2, 6)))
        if random.random() < 0.5:
            ev.append(city("cam-01", "HEALTH", status="degraded", reason="stream_lag"))

    # 3. vms-01: לפעמים timeout בתקשורת לשרת הניהול
    if random.random() < 0.01:
        ev.append(city("vms-01", "NETWORK", src="10.3.0.31", dst="10.0.0.5", result="timeout"))
    return ev


# ===== תרחיש תקיפה (סעיף 7 בחלק א' ב-PDF) =====
START = time.time()   # מתאפס ב-run()
DONE = set()   # שלבי תקיפה שכבר בוצעו, כדי שכל שלב ירוץ פעם אחת


def step(name, at_sec):
    """True פעם אחת בלבד — כשהגיע הזמן של השלב."""
    if time.time() - START >= at_sec and name not in DONE:
        DONE.add(name)
        print(f"--- attack step: {name}", file=sys.stderr)
        return True
    return False


def attack_events():
    ev = []
    S, G = ATTACK_START_SEC, ATTACK_GAP_SEC

    # 10:05 — 5 ניסיונות כושלים מ-IP חיצוני, ואז התחברות מוצלחת לחשבון admin
    if step("login", S):
        for _ in range(5):
            ev.append(city("mgmt-01", "LOGIN_FAILED", actor="admin", user="admin", src_ip=ATTACKER_IP,
                           reason="bad_password"))
        # after_failures: כמה כישלונות קדמו להתחברות — המחקר מזהה לפיו התחברות חשודה
        ev.append(city("mgmt-01", "LOGIN", actor="admin", user="admin", src_ip=ATTACKER_IP,
                       result="success", after_failures=5))
        STATE["mgmt-01"]["compromised"] = True

    # 10:07 — mgmt-01 משנה תזמון ברמזור ומפרסם "כביש סגור" על השלט
    # (אם הבלימה כבר ניתקה את התוקף — השלב הזה לא קורה)
    if step("takeover", S + 2 * G) and attacker_active():
        tc, vms = STATE["tc-01"], STATE["vms-01"]
        # mgmt-01 פותח חיבור חדש לרכיבים שהוא עומד לשנות — השלב האמצעי בשרשרת שהמחקר מחפש
        for dst_ip in ("10.1.0.11", "10.3.0.31"):
            ev.append(city("mgmt-01", "NETWORK", actor="mgmt-01", src="10.0.0.5", dst=dst_ip,
                           new_connection="true"))
        ev.append(city("tc-01", "CONFIG_CHANGE", actor="mgmt-01", param="green_sec", old=tc["green_sec"], new=2))
        ev.append(city("vms-01", "CONTENT_CHANGE", actor="mgmt-01", old=vms["msg"], new="ROAD_CLOSED"))
        tc["green_sec"] = 2
        vms["msg"] = "ROAD_CLOSED"

    # 10:08 — המקורות החיצוניים מגיבים (רק אם השלט עדיין מציג "כביש סגור")
    if step("reports", S + 3 * G) and STATE["vms-01"]["msg"] == "ROAD_CLOSED":
        ev.append(waze("JAM", "הרצל", 4, 12))
        ev.append(police("צומת הרצל", "השלט מראה כביש סגור אבל הכביש פתוח"))
        ev.append((mda("amb-12", "tc-01"), "normal"))   # בקשה תקינה — לא חלק מהתקיפה, לכן label אחר

    # כל עוד הרמזור משובש — Waze ממשיך לדווח עומס חריג
    if STATE["tc-01"]["green_sec"] == 2 and random.random() < 0.1:
        ev.append(waze("JAM", "הרצל", random.randint(3, 5), random.randint(8, 20)))
    return ev


# ===== שליחה / הדפסה =====
def emit(record, label):
    # התווית נכתבת לקובץ נפרד — היא לא נשלחת לבקרה
    with open(LABELS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps({**record, "label": label}, ensure_ascii=False) + "\n")

    if SEND:
        import requests
        try:
            requests.post(CTRL_URL, json=record, timeout=2)
        except requests.RequestException as e:
            print("send failed:", e)
    else:
        print(f"[{label}]", json.dumps(record, ensure_ascii=False))   # התווית מוצגת רק במסך, לנוחות


def run():
    global START
    START = time.time()
    LABELS_FILE.write_text("", encoding="utf-8")   # כל הרצה מתחילה קובץ labels נקי
    while True:
        with LOCK:
            batch = []
            for make, label in ((normal_events, "normal"), (fault_events, "fault"), (attack_events, "attack")):
                for r in make():
                    # ברירת מחדל: התווית של הפונקציה. רשומה יכולה לבוא כ-(record, label) כדי לדרוס אותה
                    rec, lab = r if isinstance(r, tuple) else (r, label)
                    if rec["source"] == "city_system" and is_silent(rec["raw"].split()[1]):
                        continue   # רכיב מבודד/כבוי לא שולח
                    batch.append((rec, lab))
        for rec, lab in batch:
            emit(rec, lab)
        time.sleep(TICK_SEC)


# ===== פעולות בלימה (סעיף 8 ב-PDF) =====
def apply_action(action, target):
    """משנה את מצב הרכיבים לפי הפעולה. מחזיר False אם הפעולה לא מוכרת."""
    tc, vms = STATE["tc-01"], STATE["vms-01"]

    if action == "isolate":
        STATUS[target] = "isolated"
        if target == "mgmt-01":   # התרחיש ב-PDF: הרמזור עובר לתוכנית מקומית, השלט מתנקה
            tc.update(green_sec=30, plan="local_fixed_plan")
            vms["msg"] = "BLANK"
            STATUS["tc-01"] = STATUS["vms-01"] = "degraded"

    elif action == "shutdown":
        STATUS[target] = "down"
        if target == "tc-01":
            STATUS["prio-01"] = "degraded"   # prio-01 תלוי ב-tc-01

    elif action == "restore_config":
        if target == "tc-01":
            tc.update(green_sec=30, plan="normal")
        elif target == "vms-01":
            vms["msg"] = "DRIVE_SAFE"
        else:
            return False
        STATUS[target] = "ok"

    elif action == "switch_to_fallback":
        if target == "tc-01":
            tc.update(green_sec=30, plan="local_fixed_plan")
        elif target == "vms-01":
            vms["msg"] = "BLANK"
        STATUS[target] = "degraded"

    elif action in ("block_ip", "reset_credentials"):
        STATE["mgmt-01"]["compromised"] = False   # התוקף מאבד גישה
        STATUS["mgmt-01"] = "ok"

    else:
        return False
    return True


# ===== שרת =====
@asynccontextmanager
async def lifespan(app):
    threading.Thread(target=run, daemon=True).start()   # לולאת הלוגים רצה ברקע
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/health")
def health():
    return {"service": "gen", "status": "ok"}


@app.post("/gen/action")
def gen_action(act: dict):
    target = act.get("target")
    with LOCK:
        applied = target in STATUS and apply_action(act.get("action"), target)
        new_status = STATUS.get(target)
    print(f"--- action: {act.get('action')} {target} applied={applied} → {new_status}", file=sys.stderr)
    return {"action_id": act.get("action_id"), "applied": applied, "target": target, "new_status": new_status}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=GEN_PORT, log_level="warning")
