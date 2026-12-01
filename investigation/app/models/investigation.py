from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class TimelineEvent(BaseModel):
    time: datetime
    event_id: str
    what: str


class EmergencyImpact(BaseModel):
    status: Literal[
        "affected",
        "at_risk",
        "unaffected",
        "unknown"
    ]
    component_id: str
    priority: str
    reason: str
    fallback: str | None = None


class DependencyImpact(BaseModel):
    component_id: str
    dependency_path: list[str]
    status: Literal["affected", "at_risk"]


class InvestigationReport(BaseModel):
    incident_id: str
    attack_type: str
    entry_point: str | None
    severity: Literal[
        "low",
        "medium",
        "high",
        "critical"
    ]

    confidence: float = Field(ge=0, le=1)

    affected_components: list[str]
    at_risk_components: list[str]

    affected_services: list[str]
    at_risk_services: list[str]
    critical_services: list[str]

    emergency_impact: EmergencyImpact

    available_fallbacks: dict[str, str]

    dependency_impact: list[DependencyImpact]

    evidence: list[str]
    timeline: list[TimelineEvent]
    limitations: list[str]

    summary: str