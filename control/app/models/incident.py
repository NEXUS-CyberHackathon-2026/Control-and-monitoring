from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class IncidentSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, Enum):
    OPEN = "open"
    RESOLVED = "resolved"


class ApprovalAction(str, Enum):
    CONTAIN = "contain"
    RECOVER = "recover"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=5000)
    severity: IncidentSeverity
    event_ids: list[UUID] = Field(default_factory=list)


class IncidentRecord(IncidentCreate):
    id: UUID
    status: IncidentStatus = IncidentStatus.OPEN
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: UUID
    action: ApprovalAction
    reason: str = Field(min_length=1, max_length=2000)


class ApprovalRecord(ApprovalCreate):
    id: UUID
    status: ApprovalStatus = ApprovalStatus.PENDING
    requested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    reviewed_at: datetime | None = None
    reviewer: str | None = None


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal[ApprovalStatus.APPROVED, ApprovalStatus.REJECTED]
    reviewer: str = Field(min_length=1, max_length=200)
