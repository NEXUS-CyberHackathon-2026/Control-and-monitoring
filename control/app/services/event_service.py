from uuid import UUID, uuid4

from app.models.event import EventCreate, EventRecord
from app.state.state_manager import StateManager
from app.ws.connection_manager import ConnectionManager


class EventService:
    def __init__(self, store: StateManager, connections: ConnectionManager) -> None:
        self.store = store
        self.connections = connections

    async def ingest(self, event: EventCreate) -> EventRecord:
        record = EventRecord(id=uuid4(), **event.model_dump())
        self.store.save_event(record)
        await self.connections.broadcast(
            {
                "type": "event",
                "incident_id": None,
                "time": record.occurred_at.isoformat(),
                "data": record.model_dump(mode="json"),
            }
        )
        return record

    def get_event(self, event_id: UUID) -> EventRecord | None:
        return self.store.get_event(event_id)

    def list_events(self) -> list[EventRecord]:
        return self.store.list_events()
