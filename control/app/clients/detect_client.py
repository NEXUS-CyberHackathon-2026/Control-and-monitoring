from typing import Any

from app.clients.base_client import BaseServiceClient


class DetectClient(BaseServiceClient):
    async def detect(self, event: dict[str, Any]) -> dict[str, Any]:
        return await self.post("/detect", event)
