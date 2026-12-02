from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RawRecord(ContractModel):
    source: Literal["city_system", "police", "mda", "waze"]
    received_at: datetime
    raw: Any

    @field_validator("received_at")
    @classmethod
    def require_utc_timestamp(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("received_at must include a timezone")
        return value.astimezone(timezone.utc)


class ParsedEvent(ContractModel):
    event_id: str = Field(min_length=1)
    time: datetime
    source: Literal["city_system", "police", "mda", "waze"]
    component_id: str | None
    event_type: str = Field(min_length=1)
    actor: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    # העשרה ממעבד המידע (event_examples.json) – אופציונלי, כדי שאירוע בפורמט הישן עדיין יעבור
    received_at: datetime | None = None
    ingest_delay_sec: float | None = None
    severity: Literal["informational", "warning", "error", "critical"] | None = None
    severity_level: int | None = Field(default=None, ge=0, le=3)
    generator_event_id: str | None = None
    component_type: str | None = None
    zone: str | None = None
    category: str | None = None
    metrics: dict[str, float] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)

    @field_validator("time")
    @classmethod
    def require_utc_timestamp(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("time must include a timezone")
        return value.astimezone(timezone.utc)


class DetectionVerdict(str, Enum):
    ATTACK = "attack"
    FAULT = "fault"
    NORMAL = "normal"


class DetectionRequest(ContractModel):
    window_start: datetime
    window_end: datetime
    events: list[ParsedEvent]


class Detection(ContractModel):
    detection_id: str = Field(min_length=1)
    verdict: DetectionVerdict
    confidence: float = Field(ge=0, le=1)
    components: list[str]
    evidence: list[str]
    reason: str


class IncidentPhase(str, Enum):
    DETECTED = "detected"
    INVESTIGATING = "investigating"
    CONTAINING = "containing"
    RECOVERING = "recovering"
    RESOLVED = "resolved"


class IncidentTimelineEntry(ContractModel):
    time: datetime
    event_id: str
    what: str


class Investigation(ContractModel):
    incident_id: str
    attack_type: str
    entry_point: str | None = None
    affected_components: list[str]
    affected_services: list[str]
    severity: Literal["critical", "high", "medium", "low"]
    timeline: list[IncidentTimelineEntry]
    summary: str
    # שדות נוספים ששירות המחקר מחזיר (InvestigationReport). אופציונליים – החוזה הבסיסי לא השתנה
    confidence: float | None = Field(default=None, ge=0, le=1)
    at_risk_components: list[str] = Field(default_factory=list)
    at_risk_services: list[str] = Field(default_factory=list)
    critical_services: list[str] = Field(default_factory=list)
    emergency_impact: dict[str, Any] | None = None
    available_fallbacks: dict[str, str] = Field(default_factory=dict)
    dependency_impact: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


ActionName = Literal[
    "isolate",
    "shutdown",
    "switch_to_fallback",
    "restore_config",
    "reset_credentials",
    "block_ip",
]


class IncidentMergeEntry(ContractModel):
    """תיעוד של זיהוי אחד שצורף לאירוע: למה צורף ואילו אירועים הוסיף (B2)."""
    detection_id: str
    trigger_event_id: str | None = None
    window_end: datetime
    verdict: DetectionVerdict
    confidence: float = Field(ge=0, le=1)
    components: list[str]
    evidence: list[str]
    added_event_ids: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    score: float | None = None
    rationale: str


class ManagedIncident(ContractModel):
    incident_id: str
    status: IncidentPhase
    created_at: datetime
    detection: Detection
    events: list[ParsedEvent]
    investigation: Investigation | None = None
    # --- קיבוץ אירועים (B2). כל השדות אופציונליים; detection נשאר הזיהוי שפתח את האירוע ---
    updated_at: datetime | None = None
    first_event_time: datetime | None = None
    last_event_time: datetime | None = None
    latest_detection: Detection | None = None
    detection_ids: list[str] = Field(default_factory=list)
    detection_count: int = 1
    components: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    external_ips: list[str] = Field(default_factory=list)
    merge_log: list[IncidentMergeEntry] = Field(default_factory=list)
    # זיהויים שהמשיכו להגיע אחרי שההתאוששות דיווחה resolved (הבעיה כנראה לא נפתרה בפועל)
    detections_after_resolution: int = 0
    last_detection_after_resolution: datetime | None = None
    # אם המחקר לא קבע נקודת כניסה, הבלימה מקבלת רכיב חלופי (היא דורשת entry_point) – מתועד כאן
    containment_entry_point_fallback: str | None = None
    # לתקלות: המחקר המינימלי שנבנה מהזיהוי ונשלח להתאוששות (תקלות לא עוברות חקירה)
    recovery_context: dict[str, Any] | None = None


class DetectionRecord(ContractModel):
    """זיהוי שנשמר בבקרה (B1/B3/B4): החוזה המקורי + איזה אירוע הפעיל אותו + קישור לאירוע."""
    seq: int
    trigger_event_id: str
    window_start: datetime
    window_end: datetime
    detection: Detection
    received_at: datetime
    incident_id: str | None = None
    analysis_available: bool = False


class ContainmentOption(ContractModel):
    option_id: str
    action: ActionName
    target: str
    stops_threat: Literal["none", "partial", "full"]
    service_impact: list[str]
    risk: Literal["low", "medium", "high"]
    recommended: bool
    reason: str


class ContainmentOptions(ContractModel):
    incident_id: str
    options: list[ContainmentOption]

    @model_validator(mode="after")
    def require_unique_option_ids(self):
        option_ids = [option.option_id for option in self.options]
        if len(option_ids) != len(set(option_ids)):
            raise ValueError("option_id values must be unique within an incident")
        return self


class Finding(ContractModel):
    incident_id: str = Field(min_length=1)
    finding_id: str = Field(min_length=1)
    component_id: str = Field(min_length=1)
    is_final: bool


class ActionApproval(ContractModel):
    incident_id: str
    option_id: str
    approved_by: str = Field(min_length=1, max_length=200)


class GeneratorAction(ContractModel):
    action_id: str
    incident_id: str
    option_id: str
    action: ActionName
    target: str
    mode: Literal["approval"] = "approval"


class AppliedAction(GeneratorAction):
    applied: bool
    new_status: Literal["ok", "degraded", "down", "isolated"] | None = None
    approved_by: str | None = None


class ComponentAsset(ContractModel):
    component_id: str
    type: str
    zone: str
    ip: str
    services: list[str]
    depends_on: list[str]
    fallback: str | None = None


class ComponentStatus(ContractModel):
    component_id: str
    status: Literal["ok", "degraded", "down", "isolated"]


class RecoveryServiceStatus(ContractModel):
    service: str
    status: Literal["ok", "degraded", "down"]
    priority: int = Field(ge=1)
    next_step: str


class RecoveryRequest(ContractModel):
    incident_id: str
    investigation: dict[str, Any]
    applied_actions: list[AppliedAction]
    component_status: list[ComponentStatus]


class RecoveryResult(ContractModel):
    incident_id: str
    overall: Literal["recovering", "resolved"]
    progress_pct: int = Field(ge=0, le=100)
    services: list[RecoveryServiceStatus]


class UIMessage(ContractModel):
    type: Literal[
        "event",
        "component_status",
        "detection",
        "incident",
        "incident_update",
        "investigation",
        "options",
        "action",
        "recovery",
    ]
    incident_id: str | None
    time: datetime
    data: dict[str, Any]
    # מספר רץ של האירוע בבקרה (סדר הקבלה) – בהודעות event ו-detection. מאפשר השלמה אחרי ניתוק (B4)
    seq: int | None = None
