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
    # המחקר מחזיר שדות נוספים (confidence, at_risk_*, evidence, emergency_impact...)
    # מקבלים אותם ומעבירים הלאה לבלימה, להתאוששות ולפרונט
    model_config = ConfigDict(extra="allow")

    incident_id: str
    attack_type: str
    entry_point: str | None = None
    affected_components: list[str]
    affected_services: list[str]
    severity: Literal["critical", "high", "medium", "low"]
    timeline: list[IncidentTimelineEntry]
    summary: str


ActionName = Literal[
    "isolate",
    "shutdown",
    "switch_to_fallback",
    "restore_config",
    "reset_credentials",
    "block_ip",
]


class ManagedIncident(ContractModel):
    incident_id: str
    status: IncidentPhase
    created_at: datetime
    detection: Detection
    events: list[ParsedEvent]
    investigation: Investigation | None = None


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
        "investigation",
        "options",
        "action",
        "recovery",
    ]
    incident_id: str | None
    time: datetime
    data: dict[str, Any]
