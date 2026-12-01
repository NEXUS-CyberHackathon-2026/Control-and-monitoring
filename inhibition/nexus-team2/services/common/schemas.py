"""
מודלים של Pydantic לפי החוזים (contracts).

השדות והערכים המותרים לקוחים 1:1 מה-PDF ומקבצי הדוגמה.
לא הוספנו אף שדה. Literal מגביל שדה לרשימת ערכים סגורה,
כך שערך לא חוקי (למשל severity="huge") ייחסם עם שגיאה 422.
"""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

# ערכים מותרים, מתוך המסמך
Severity = Literal["critical", "high", "medium", "low"]
CityService = Literal[
    "traffic_flow", "emergency_priority", "video_monitoring", "road_info", "parking"
]
ComponentStatusValue = Literal["ok", "degraded", "down", "isolated"]
ActionType = Literal[
    "isolate", "block_ip", "reset_credentials",
    "restore_config", "switch_to_fallback", "shutdown",
]
ActionMode = Literal["auto", "approval"]


# ---------- 06: מחקר ----------
class Finding(BaseModel):
    """ממצא חלקי: מחקר -> בלימה (06_finding.json)."""
    incident_id: str
    finding_id: str
    component_id: str
    finding: str
    is_final: bool


class TimelineItem(BaseModel):
    time: datetime
    event_id: str
    what: str


class Investigation(BaseModel):
    """תוצאת מחקר מלאה (06_investigation.json)."""
    incident_id: str
    attack_type: str
    entry_point: str
    affected_components: list[str]
    affected_services: list[CityService]
    severity: Severity
    timeline: list[TimelineItem]
    summary: str


# ---------- 08: פעולת בלימה ----------
class Action(BaseModel):
    """פעולה: בלימה -> מחולל (08_action.json)."""
    action_id: str
    incident_id: str
    option_id: str
    action: ActionType
    target: str
    mode: ActionMode


class AppliedAction(Action):
    """פעולה שבוצעה, כפי שמופיעה ב-applied_actions של 09_recover_request.json."""
    applied: bool


# ---------- 09: התאוששות ----------
class ComponentStatus(BaseModel):
    component_id: str
    status: ComponentStatusValue


class RecoverRequest(BaseModel):
    """בקשת התאוששות: בקרה -> התאוששות (09_recover_request.json)."""
    incident_id: str
    investigation: Investigation
    applied_actions: list[AppliedAction]
    component_status: list[ComponentStatus]
