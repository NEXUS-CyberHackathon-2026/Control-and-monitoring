from typing import Any

from app.clients.base_client import BaseServiceClient
from app.models.contracts import RecoveryRequest
from app.models.incident import ApprovalAction, ApprovalRecord, ApprovalStatus, IncidentRecord


class RecoverClient(BaseServiceClient):
    async def assess(self, request: RecoveryRequest) -> dict[str, Any]:
        return await self.post("/recover", request.model_dump(mode="json"))

    async def recover(self, incident: IncidentRecord, approval: ApprovalRecord) -> dict[str, Any]:
        if (
            approval.status != ApprovalStatus.APPROVED
            or approval.action != ApprovalAction.RECOVER
            or approval.incident_id != incident.id
        ):
            raise ValueError("A matching approved recovery request is required")
        payload: dict[str, Any] = {
            "incident": incident.model_dump(mode="json"),
            "approval_id": str(approval.id),
        }
        return await self.post("/recover", payload)
