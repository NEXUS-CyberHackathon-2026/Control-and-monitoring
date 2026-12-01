from uuid import UUID, uuid4

from app.models.incident import IncidentCreate, IncidentRecord
from app.state.state_manager import StateManager


class IncidentService:
    def __init__(self, store: StateManager) -> None:
        self.store = store

    def create_incident(self, incident: IncidentCreate) -> IncidentRecord:
        missing_ids = [event_id for event_id in incident.event_ids if self.store.get_event(event_id) is None]
        if missing_ids:
            raise ValueError(f"Unknown event id(s): {', '.join(str(item) for item in missing_ids)}")
        record = IncidentRecord(id=uuid4(), **incident.model_dump())
        self.store.save_incident(record)
        return record

    def get_incident(self, incident_id: UUID) -> IncidentRecord | None:
        return self.store.get_incident(incident_id)

    def list_incidents(self) -> list[IncidentRecord]:
        return self.store.list_incidents()
