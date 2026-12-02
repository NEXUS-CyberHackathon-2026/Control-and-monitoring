from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, ConfigDict, Field

from app.api.dependencies import get_orchestration_service
from app.clients.base_client import ServiceIntegrationError
from app.models.contracts import ManagedIncident, RecoveryResult, UIMessage
from app.services.orchestration_service import OrchestrationService

router = APIRouter()


class RecoveryRetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)


@router.get("/health")
def health() -> dict[str, str]:
    return {"service": "ctrl", "status": "ok"}


@router.post("/recover")
async def retry_recovery(
    request: RecoveryRetryRequest,
    service: OrchestrationService = Depends(get_orchestration_service),
) -> RecoveryResult:
    try:
        result = await service.retry_recovery(request.incident_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ServiceIntegrationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return result


@router.get("/incidents", response_model=list[ManagedIncident])
def list_managed_incidents(
    request: Request,
    response: Response,
    status_filter: str | None = Query(None, alias="status"),
    verdict: str | None = None,
    updated_since: datetime | None = None,
    offset: int = Query(0, ge=0),
    limit: int | None = Query(None, ge=1, le=2000),
) -> list[ManagedIncident]:
    """בלי פרמטרים – בדיוק כמו קודם (כל האירועים). B4: סינון ודפדוף אופציונליים."""
    incidents = request.app.state.orchestration.state.list_incidents()
    if status_filter:
        incidents = [i for i in incidents if i.status.value == status_filter]
    if verdict:
        incidents = [i for i in incidents if i.detection.verdict.value == verdict]
    if updated_since:
        incidents = [i for i in incidents if (i.updated_at or i.created_at) >= updated_since]
    response.headers["X-Total-Count"] = str(len(incidents))
    return incidents[offset:offset + limit if limit else None]


@router.get("/incidents/{incident_id}", response_model=ManagedIncident)
def get_managed_incident(incident_id: str, request: Request) -> ManagedIncident:
    incident = request.app.state.orchestration.state.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


@router.websocket("/ws")
async def websocket_updates(websocket: WebSocket) -> None:
    application_state = websocket.app.state
    connections = application_state.connections
    await connections.connect(websocket)
    try:
        for component_status in application_state.orchestration.state.component_statuses():
            message = UIMessage(
                type="component_status",
                incident_id=None,
                time=datetime.now(timezone.utc),
                data=component_status.model_dump(mode="json"),
            )
            await websocket.send_json(message.model_dump(mode="json"))
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await connections.disconnect(websocket)
