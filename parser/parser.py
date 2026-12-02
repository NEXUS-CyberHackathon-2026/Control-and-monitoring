"""NEXUS parser — מעבד: רשומה גולמית (סעיף 1 ב-PDF) → EVENT אחיד (סעיף 2).
הרצה: python parser.py
"""
import json
import threading
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse

PARSER_PORT = 8002
ASSETS = json.loads((Path(__file__).parent.parent / "gen" / "assets.json").read_text(encoding="utf-8"))
COMPONENTS = {a["component_id"] for a in ASSETS}
IP_TO_COMPONENT = {a["ip"]: a["component_id"] for a in ASSETS}

# מיקום → רכיב (משטרה ו-Waze). מחפשים את המילה בתוך הטקסט, כך ש"צומת הרצל" ו"הרצל" שניהם נתפסים
LOCATIONS = {"הרצל": "tc-01"}

# ===== event_id רץ =====
_counter = 0
_lock = threading.Lock()   # FastAPI מריץ בקשות במקביל


def next_event_id():
    global _counter
    with _lock:
        _counter += 1
        return f"evt-{_counter:06d}"


# ===== עזרים =====
def to_value(v):
    """'30' → 30, 'true' → True, כל השאר נשאר מחרוזת ('10.0.0.5', 'mgmt-01')."""
    if v.lstrip("-").isdigit():
        return int(v)
    if v in ("true", "false"):
        return v == "true"
    return v


def location_to_component(*texts):
    for text in texts:
        for place, comp in LOCATIONS.items():
            if place in text:
                return comp
    return None


# ===== פרסור לפי מקור =====
def parse_city_system(raw, received_at):
    # "<זמן> <רכיב> <EVENT_TYPE> key=value key=value ..."
    time, comp, event_type, *pairs = raw.split()
    if comp not in COMPONENTS:
        raise ValueError(f"unknown component: {comp}")
    details = {}
    for p in pairs:
        k, v = p.split("=", 1)
        details[k] = to_value(v)
    actor = details.pop("actor", None)
    if event_type == "NETWORK" and details.get("dst") in IP_TO_COMPONENT:
        # dst=10.1.0.11 → dst=tc-01 (המחקר משווה dst לרכיב), ה-IP נשמר ב-dst_ip
        details["dst_ip"] = details["dst"]
        details["dst"] = details["dst_component"] = IP_TO_COMPONENT[details["dst_ip"]]
    return time, comp, event_type, actor, details


def parse_police(raw, received_at):
    text, location = raw["text"], raw["location"]
    if "שלט" in text:
        comp = "vms-01"
    elif "רמזור" in text:
        comp = "tc-01"
    else:
        comp = location_to_component(location)
    details = {k: v for k, v in raw.items() if k != "report_time"}
    return raw["report_time"], comp, "POLICE_REPORT", None, details


def parse_mda(raw, received_at):
    comp = raw["intersection"] if raw["intersection"] in COMPONENTS else None
    return received_at, comp, "PRIORITY_REQUEST", None, dict(raw)


def parse_waze(raw, received_at):
    comp = location_to_component(raw["street"])
    return received_at, comp, "TRAFFIC_ALERT", None, dict(raw)


PARSERS = {"city_system": parse_city_system, "police": parse_police,
           "mda": parse_mda, "waze": parse_waze}


# ===== שרת =====
app = FastAPI()


@app.get("/health")
def health():
    return {"service": "parser", "status": "ok"}


@app.post("/parse")
def parse(record: dict):
    try:
        source = record["source"]
        time, comp, event_type, actor, details = PARSERS[source](record["raw"], record.get("received_at"))
    except Exception as e:   # רשומה שבורה לא מפילה את השירות
        return JSONResponse(status_code=400, content={"error": f"{type(e).__name__}: {e}"})
    return {"event_id": next_event_id(), "time": time, "source": source, "component_id": comp,
            "event_type": event_type, "actor": actor, "details": details}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=PARSER_PORT, log_level="warning")
