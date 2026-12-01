from fastapi import APIRouter
from fastapi import WebSocket, WebSocketDisconnect

from app.api.endpoints.approve import router as approve_router
from app.api.endpoints.health import router as health_router
from app.api.endpoints.incidents import router as incidents_router
from app.api.endpoints.events import router as events_router

api_router = APIRouter()
api_router.include_router(health_router, tags=["health"])
api_router.include_router(events_router, prefix="/events", tags=["events"])
api_router.include_router(incidents_router, prefix="/incidents", tags=["incidents"])
api_router.include_router(approve_router, prefix="/approvals", tags=["approvals"])


@api_router.websocket("/ws")
async def websocket_updates(websocket: WebSocket) -> None:
    connections = websocket.app.state.connections
    await connections.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await connections.disconnect(websocket)
