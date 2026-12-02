"""קטלוג משותף: רכיבי העיר (assets.json), כינויים, מיפוי IP, מיקומים וערכי ייחוס.

כל מה שמעבד המידע צריך לדעת על העולם – במקום אחד.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
ASSETS_PATH = Path(os.getenv("NEXUS_ASSETS_FILE", ROOT_DIR / "gen" / "assets.json"))

SOURCES = ("city_system", "police", "mda", "waze")
EXTERNAL_SOURCES = ("police", "mda", "waze")

EVENT_TYPES = ("HEALTH", "STATUS", "NETWORK", "LOGIN", "LOGIN_FAILED", "CONFIG_CHANGE", "CONTENT_CHANGE",
               "PRIVILEGE_CHANGE", "POLICE_REPORT", "PRIORITY_REQUEST", "TRAFFIC_ALERT")

# קטגוריה לכל סוג אירוע – הבסיס לגרפים המוערמים ("מה סוג הפעילות לאורך זמן")
CATEGORY = {
    "HEALTH": "telemetry", "STATUS": "telemetry",
    "NETWORK": "network",
    "LOGIN": "auth", "LOGIN_FAILED": "auth", "PRIVILEGE_CHANGE": "auth",
    "CONFIG_CHANGE": "change", "CONTENT_CHANGE": "change",
    "POLICE_REPORT": "external", "PRIORITY_REQUEST": "external", "TRAFFIC_ALERT": "external",
}
CATEGORIES = ("telemetry", "network", "auth", "change", "external")

SEVERITIES = ("informational", "warning", "error", "critical")
SEVERITY_LEVEL = {name: level for level, name in enumerate(SEVERITIES)}

# חומרה ברירת מחדל כשהמקור לא שלח (לפי סוג האירוע)
DEFAULT_SEVERITY = {"LOGIN_FAILED": "warning", "PRIVILEGE_CHANGE": "warning"}

# סטטוס רכיב → רמה מספרית לגרף (0 תקין … 3 נפל)
STATUS_LEVEL = {"ok": 0, "up": 0, "degraded": 1, "lag": 1, "error": 2, "down": 3, "none": 3, "offline": 3}

# כינויים שמופיעים בתיעוד (event_examples.json) → המזהה האמיתי ב-assets.json
COMPONENT_ALIASES = {"tl-01": "tc-01", "sign-01": "vms-01", "park-01": "pk-01"}

# מיקום / רחוב → רכיב (משטרה ו-Waze). מחפשים תת-מחרוזת, באותיות קטנות.
LOCATION_COMPONENTS = {"הרצל": "tc-01", "herzl": "tc-01"}
# מילות מפתח בטקסט דיווח משטרה → רכיב (קודם השלט, אחר כך הרמזור)
TEXT_COMPONENTS = (("שלט", "vms-01"), ("sign", "vms-01"), ("רמזור", "tc-01"), ("traffic light", "tc-01"),
                   ("signal", "tc-01"), ("מצלמ", "cam-01"), ("camera", "cam-01"))

# ערכי ייחוס לזיהוי חריגות תוכן (מתוך הגדרות המחולל)
KNOWN_SIGN_MESSAGES = {"DRIVE_SAFE", "TRAFFIC_AHEAD", "ROADWORK_AHEAD", "SLOW_DOWN", "USE_PUBLIC_TRANSPORT",
                       "EVENT_TRAFFIC", "BLANK", "DRIVE_SLOW"}
KNOWN_TRAFFIC_PLANS = {"normal", "rush_hour", "night", "event_plan", "local_fixed_plan"}
SAFE_GREEN_SEC = (10, 90)     # משך ירוק מחוץ לטווח = חשוד מבחינה בטיחותית
PRIVILEGED_ROLES = {"admin", "administrator", "root", "superuser"}
FAILED_NETWORK_RESULTS = {"denied", "reset", "timeout"}
STRONG_AUTH_METHODS = {"vpn_mfa", "ssh_key"}
WEAK_AUTH_METHODS = {"default_password"}

# תקשורת שגרתית ידועה: (רכיב שולח, רכיב מקבל, פורט)
ROUTINE_FLOWS = {("tc-01", "mgmt-01", 443), ("cam-01", "mgmt-01", 554), ("mgmt-01", "vms-01", 443),
                 ("pk-01", "mgmt-01", 1883), ("prio-01", "tc-01", 443), ("mgmt-01", "cam-01", 554),
                 ("vms-01", "mgmt-01", 443), ("cam-01", "mgmt-01", 443)}
COMMON_PORTS = {443, 554, 1883, 873}

_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                     "127.0.0.0/8")]


def load_assets(path: Path = ASSETS_PATH) -> list[dict]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


class Catalog:
    """רכיבים, כתובות וכינויים – נטען פעם אחת."""

    def __init__(self, assets: list[dict]):
        self.assets = {a["component_id"]: a for a in assets}
        self.by_ip = {a["ip"]: a["component_id"] for a in assets if a.get("ip")}

    @classmethod
    def default(cls) -> "Catalog":
        return cls(load_assets())

    def resolve(self, component_id) -> str | None:
        """מזהה רכיב (או כינוי) → מזהה אמיתי; None אם לא ידוע."""
        if not isinstance(component_id, str) or not component_id:
            return None
        component_id = COMPONENT_ALIASES.get(component_id, component_id)
        return component_id if component_id in self.assets else None

    def component_type(self, component_id) -> str | None:
        asset = self.assets.get(component_id)
        return asset["type"] if asset else None

    def zone(self, component_id) -> str | None:
        asset = self.assets.get(component_id)
        return asset["zone"] if asset else None

    def component_for_ip(self, ip) -> str | None:
        return self.by_ip.get(ip) if isinstance(ip, str) else None


def is_external_ip(ip) -> bool | None:
    """True = כתובת ציבורית (מחוץ לרשת העירייה). None אם זו לא כתובת IP."""
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return not any(address in net for net in _PRIVATE_NETS)


def location_component(*texts) -> str | None:
    for text in texts:
        lowered = str(text or "").lower()
        for place, component_id in LOCATION_COMPONENTS.items():
            if place in lowered:
                return component_id
    return None


def text_component(text) -> str | None:
    lowered = str(text or "").lower()
    for keyword, component_id in TEXT_COMPONENTS:
        if keyword in lowered:
            return component_id
    return None
