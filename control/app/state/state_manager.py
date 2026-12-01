from threading import RLock
from uuid import UUID

from app.models.event import EventRecord
from app.models.incident import ApprovalRecord, ApprovalStatus, IncidentRecord


class StateManager:
    """Thread-safe in-memory store; replace with durable storage for production."""

    def __init__(self) -> None:
        self._events: dict[UUID, EventRecord] = {}
        self._incidents: dict[UUID, IncidentRecord] = {}
        self._approvals: dict[UUID, ApprovalRecord] = {}
        self._lock = RLock()

    def save_event(self, event: EventRecord) -> None:
        with self._lock:
            self._events[event.id] = event

    def get_event(self, event_id: UUID) -> EventRecord | None:
        with self._lock:
            return self._events.get(event_id)

    def list_events(self) -> list[EventRecord]:
        with self._lock:
            return list(self._events.values())

    def save_incident(self, incident: IncidentRecord) -> None:
        with self._lock:
            self._incidents[incident.id] = incident

    def get_incident(self, incident_id: UUID) -> IncidentRecord | None:
        with self._lock:
            return self._incidents.get(incident_id)

    def list_incidents(self) -> list[IncidentRecord]:
        with self._lock:
            return list(self._incidents.values())

    def save_approval(self, approval: ApprovalRecord) -> None:
        with self._lock:
            self._approvals[approval.id] = approval

    def get_approval(self, approval_id: UUID) -> ApprovalRecord | None:
        with self._lock:
            return self._approvals.get(approval_id)

    def update_pending_approval(self, approval: ApprovalRecord) -> bool:
        with self._lock:
            current = self._approvals.get(approval.id)
            if current is None or current.status != ApprovalStatus.PENDING:
                return False
            self._approvals[approval.id] = approval
            return True
