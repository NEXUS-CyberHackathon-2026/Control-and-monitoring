from typing import Any

from app.clients.base_client import BaseServiceClient


class InvestigateClient(BaseServiceClient):
    async def investigate(self, incident: dict[str, Any]) -> dict[str, Any]:
        return await self.post("/investigate", incident)
