from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Event(BaseModel):
    event_id: str
    time: datetime
    source: str
    component_id: str | None
    event_type: str
    actor: str | None = None
    details: dict[str, Any]


class Detection(BaseModel):
    detection_id: str
    verdict: str
    confidence: float = Field(ge=0, le=1)
    components: list[str]
    evidence: list[str]
    reason: str


class InvestigationRequest(BaseModel):
    incident_id: str
    status: str
    created_at: datetime
    detection: Detection
    events: list[Event]