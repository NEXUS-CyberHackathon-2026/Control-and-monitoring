from typing import Any

from app.clients.base_client import BaseServiceClient
from app.models.contracts import GeneratorAction


class GeneratorClient(BaseServiceClient):
    async def apply_action(self, action: GeneratorAction) -> dict[str, Any]:
        return await self.post("/gen/action", action.model_dump(mode="json"))
