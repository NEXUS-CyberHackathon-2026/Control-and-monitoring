"""מודלי Pydantic: מבנה הבקשה והתשובות, לפי החוזה המשותף של NEXUS.

DetectRequest  – מה שהבקרה שולחת ל-POST /detect.
Detection      – מה ש-/detect מחזיר: בדיוק 6 שדות (extra='forbid' – אי אפשר להוסיף שדה בטעות).
DetectionReport – דוח מורחב ל-POST /detect/analysis (לא חלק מהחוזה; מיועד לדמו, לפרונט או למחקר אם יבקשו).
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from utils.time_utils import TimeParseError, parse_utc


class DetectRequest(BaseModel):
    window_start: str
    window_end: str
    # האירועים נשארים dict: אירוע פגום אחד ייפסל ב-intake ולא יפיל את כל הבקשה
    events: list[Any] = Field(default_factory=list)

    @field_validator("window_start", "window_end")
    @classmethod
    def _valid_time(cls, value: str) -> str:
        try:
            parse_utc(value)
        except TimeParseError as exc:
            raise ValueError(str(exc)) from exc
        return value

    @model_validator(mode="after")
    def _order(self) -> "DetectRequest":
        if parse_utc(self.window_end) < parse_utc(self.window_start):
            raise ValueError("window_end לפני window_start")
        return self


class Detection(BaseModel):
    """DETECTION – החוזה המשותף. אין להוסיף שדות."""
    model_config = ConfigDict(extra="forbid")
    detection_id: str
    verdict: Literal["normal", "fault", "attack"]
    confidence: float = Field(ge=0.0, le=1.0)
    components: list[str]
    evidence: list[str]
    reason: str


class Health(BaseModel):
    service: str
    status: str


class EntryPoint(BaseModel):
    component_id: str
    type: str | None
    reason: str
    certainty: Literal["possible"]


class EvidenceItem(BaseModel):
    type: str
    kind: str
    engines: list[str]
    component_id: str | None
    components: list[str]
    description: str
    supporting: list[str]
    event_ids: list[str]
    chain_event_ids: list[str]
    weight: float


class SequenceStep(BaseModel):
    time: str
    event_id: str
    component_id: str | None
    event_type: str
    description: str


class ExternalContext(BaseModel):
    event_id: str
    source: str
    event_type: str
    component_id: str | None
    time: str
    role: Literal["explanation", "corroboration", "impact", "legitimate", "info"]
    description: str
    linked_to: str | None
    link: str | None
    counted_as_evidence: bool


class RelatedComponent(BaseModel):
    component_id: str
    relation: str
    reason: str


class OtherIncident(BaseModel):
    verdict: Literal["normal", "fault", "attack"]
    status: str
    severity: str
    confidence: float
    components: list[str]
    summary: str
    event_ids: list[str]


class DetectionReport(BaseModel):
    detection_id: str
    verdict: Literal["normal", "fault", "attack"]
    status: Literal["attack_suspected", "fault_detected", "needs_review", "clear", "no_data"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    window: dict[str, str]
    entry_point: EntryPoint | None
    affected_components: list[str]
    related_components: list[RelatedComponent]
    evidence: list[EvidenceItem]
    attack_sequence: list[SequenceStep]
    external_context: list[ExternalContext]
    other_incidents: list[OtherIncident]
    engines_run: list[str]
    analysis: dict[str, Any]
    missing_information: list[str]
    reasoning: str
    recommended_next_step: Literal["investigation", "maintenance", "monitor", "none", "check_data_flow"]


class DetectionFull(BaseModel):
    """POST /detect/full – החוזה (בדיוק כמו /detect) + הדוח המלא (כמו /detect/analysis) מאותה הרצה."""
    detection: Detection
    analysis: DetectionReport
