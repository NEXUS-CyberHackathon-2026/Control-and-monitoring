from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.dependencies import get_event_service
from app.models.event import EventCreate, EventRecord
from app.services.event_service import EventService

router = APIRouter()


@router.post("", response_model=EventRecord, status_code=status.HTTP_201_CREATED)
async def ingest_event(
    event: EventCreate,
    service: EventService = Depends(get_event_service),
) -> EventRecord:
    return await service.ingest(event)


@router.get("", response_model=list[EventRecord])
def list_events(service: EventService = Depends(get_event_service)) -> list[EventRecord]:
    return service.list_events()


@router.get("/{event_id}", response_model=EventRecord)
def get_event(event_id: UUID, service: EventService = Depends(get_event_service)) -> EventRecord:
    event = service.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return event
