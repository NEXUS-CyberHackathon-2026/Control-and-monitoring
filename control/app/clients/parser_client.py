from typing import Any

from app.clients.base_client import BaseServiceClient


class ParserClient(BaseServiceClient):
    async def parse(self, event: dict[str, Any]) -> dict[str, Any]:
        return await self.post("/parse", event)
