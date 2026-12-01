from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.dependencies import get_incident_service
from app.models.incident import IncidentCreate, IncidentRecord
from app.services.incident_service import IncidentService

router = APIRouter()


@router.post("", response_model=IncidentRecord, status_code=status.HTTP_201_CREATED)
def create_incident(
    incident: IncidentCreate,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentRecord:
    try:
        return service.create_incident(incident)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("", response_model=list[IncidentRecord])
def list_incidents(service: IncidentService = Depends(get_incident_service)) -> list[IncidentRecord]:
    return service.list_incidents()


@router.get("/{incident_id}", response_model=IncidentRecord)
def get_incident(
    incident_id: UUID,
    service: IncidentService = Depends(get_incident_service),
) -> IncidentRecord:
    incident = service.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident
