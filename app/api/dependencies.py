from fastapi import Request

from app.services.approval_service import ApprovalService
from app.services.event_service import EventService
from app.services.incident_service import IncidentService
from app.services.orchestration_service import OrchestrationService
from app.state.state_manager import StateManager
from app.ws.connection_manager import ConnectionManager


def get_store(request: Request) -> StateManager:
    return request.app.state.store


def get_connections(request: Request) -> ConnectionManager:
    return request.app.state.connections


def get_event_service(request: Request) -> EventService:
    return EventService(get_store(request), get_connections(request))


def get_incident_service(request: Request) -> IncidentService:
    return IncidentService(get_store(request))


def get_approval_service(request: Request) -> ApprovalService:
    return ApprovalService(get_store(request))


def get_orchestration_service(request: Request) -> OrchestrationService:
    return request.app.state.orchestration
