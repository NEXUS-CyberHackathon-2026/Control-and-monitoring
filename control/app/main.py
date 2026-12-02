from fastapi import FastAPI

from app.api.endpoints.approve import control_router as approve_control_router
from app.api.endpoints.control import router as control_router
from app.api.endpoints.history import router as history_router
from app.api.endpoints.ingest import router as ingest_router
from app.api.router import api_router
from app.clients.factory import ServiceClients, create_clients
from app.config import Settings, get_settings
from app.services.orchestration_service import OrchestrationService
from app.state.state_manager import StateManager
from app.state.orchestration_state import OrchestrationState
from app.ws.connection_manager import ConnectionManager


def create_app(
    clients: ServiceClients | None = None,
    settings: Settings | None = None,
) -> FastAPI:
    configuration = settings or get_settings()
    application = FastAPI(title="Control and Monitoring API", version="0.1.0")
    application.state.store = StateManager()
    application.state.connections = ConnectionManager()
    application.state.clients = clients or create_clients(configuration)
    application.state.orchestration = OrchestrationService(
        state=OrchestrationState(configuration.assets_file),
        clients=application.state.clients,
        connections=application.state.connections,
        settings=configuration,
    )
    application.include_router(ingest_router)
    application.include_router(approve_control_router)
    application.include_router(control_router)
    application.include_router(history_router)
    application.include_router(api_router, prefix="/api/v1")
    return application


app = create_app()
