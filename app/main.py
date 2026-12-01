from fastapi import FastAPI

from app.api.router import api_router
from app.state.state_manager import StateManager
from app.ws.connection_manager import ConnectionManager


def create_app() -> FastAPI:
    application = FastAPI(title="Control and Monitoring API", version="0.1.0")
    application.state.store = StateManager()
    application.state.connections = ConnectionManager()
    application.include_router(api_router, prefix="/api/v1")
    return application


app = create_app()
