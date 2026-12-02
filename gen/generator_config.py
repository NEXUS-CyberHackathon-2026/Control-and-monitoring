"""הגדרות המחולל: ברירות מחדל, נתוני הרכיבים, משתמשים וכתובות IP.

את ברירות המחדל אפשר לשנות כאן או משורת הפקודה (python gen.py --help).
"""
import json
from dataclasses import dataclass
from pathlib import Path

GEN_DIR = Path(__file__).parent

# ===== ברירות מחדל (כמו בגרסה הקודמת) =====
SEND = False                                 # False = הדפסה למסך, True = שליחה לבקרה
CONTROL_INGEST_URL = "http://localhost:8000/ingest"
GEN_PORT = 8001                              # לכאן הבלימה שולחת POST /gen/action
TICK_SECONDS = 1.0                           # כל כמה שניות נוצרת קבוצת אירועים
ATTACK_START_SECONDS = 300                   # תרחיש הדמו מה-PDF מתחיל 5 דק' אחרי ההפעלה. לבדיקות: 30
ATTACK_STEP_GAP_SECONDS = 60                 # מרווח בין שלבי תרחיש הדמו. לבדיקות: 10
LABELS_FILE = GEN_DIR / "labels.jsonl"       # התווית הנכונה לכל אירוע – רק למדידה, לא נשלחת לבקרה

# ===== רכיבי העיר (מתוך assets.json – אותו קובץ שה-Parser קורא) =====
ASSETS = json.loads((GEN_DIR / "assets.json").read_text(encoding="utf-8"))
COMPONENT_IDS = [asset["component_id"] for asset in ASSETS]
COMPONENT_IPS = {asset["component_id"]: asset["ip"] for asset in ASSETS}

MANAGEMENT_SERVER = "mgmt-01"
TRAFFIC_LIGHT = "tc-01"
CAMERA = "cam-01"
ROAD_SIGN = "vms-01"
PARKING_SENSOR = "pk-01"
EMERGENCY_PRIORITY = "prio-01"

# ===== משתמשים וכתובות =====
OPERATOR_USERS = ["operator_dana", "operator_yossi", "operator_noa", "operator_eli"]
TECHNICIAN_USERS = ["tech_avi", "tech_rina"]
ADMIN_USER = "admin"
OPERATOR_WORKSTATION_IPS = [f"10.0.0.{number}" for number in range(20, 40)]
BACKUP_SERVER_IP = "10.0.0.50"                    # גיבוי פנימי
CLOUD_BACKUP_IPS = ["52.29.14.80", "52.29.14.81"]  # גיבוי חיצוני מתוכנן – תעבורה גדולה אבל לגיטימית
ADMIN_HOME_VPN_IPS = ["79.177.12.34", "84.229.60.18", "109.67.201.9"]   # מנהל שמתחבר מהבית
ATTACKER_IP_PREFIXES = ["185.220.101.", "45.155.205.", "91.240.118.", "103.75.190."]
DEMO_ATTACKER_IP = "185.220.101.7"                # התוקף מתרחיש הדמו ב-PDF

# הודעות לגיטימיות בשלט, ותוכניות רמזור מוכרות
NORMAL_SIGN_MESSAGES = ["DRIVE_SAFE", "TRAFFIC_AHEAD", "ROADWORK_AHEAD", "SLOW_DOWN", "USE_PUBLIC_TRANSPORT"]
TRAFFIC_LIGHT_PLANS = ["normal", "rush_hour", "night"]
STREETS = ["הרצל", "יפו", "בן יהודה", "אלנבי"]   # רק "הרצל" ממופה לרכיב (tc-01) ב-Parser


@dataclass
class Settings:
    """כל מה שאפשר לכוונן בהרצה אחת. ההסתברויות הן לשנייה של זמן מדומה."""
    send: bool = SEND
    control_url: str = CONTROL_INGEST_URL
    port: int = GEN_PORT
    tick_seconds: float = TICK_SECONDS
    seed: int | None = None                        # אותו seed + אותן הגדרות = אותו dataset
    max_events: int | None = None                  # None = רץ ללא הגבלה
    max_scenarios: int | None = None               # מקסימום תרחישים אקראיים (לא כולל הדמו)
    normal_activity_scale: float = 1.0             # מכפיל לקצב הפעילות הרגילה (0.5 = חצי, 2 = כפול)
    attack_scenario_probability: float = 0.002     # סיכוי לשנייה שיתחיל תרחיש תקיפה אקראי
    fault_scenario_probability: float = 0.004      # סיכוי לשנייה שיתחיל תרחיש תקלה
    ambiguous_scenario_probability: float = 0.005  # סיכוי לשנייה שיתחיל תרחיש "חשוד אבל תקין"
    demo_scenario: bool = True                     # תרחיש ה-PDF (סוללה ב-10:00, תקיפה ב-10:05)
    attack_start_seconds: float = ATTACK_START_SECONDS
    attack_step_gap_seconds: float = ATTACK_STEP_GAP_SECONDS
    labels_file: Path = LABELS_FILE
