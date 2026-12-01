from typing import Any

from app.clients.base_client import BaseServiceClient
from app.models.incident import ApprovalAction, ApprovalRecord, ApprovalStatus, IncidentRecord


class ContainClient(BaseServiceClient):
    async def contain(self, incident: IncidentRecord, approval: ApprovalRecord) -> dict[str, Any]:
        if (
            approval.status != ApprovalStatus.APPROVED
            or approval.action != ApprovalAction.CONTAIN
            or approval.incident_id != incident.id
        ):
            raise ValueError("A matching approved containment request is required")
        payload: dict[str, Any] = {
            "incident": incident.model_dump(mode="json"),
            "approval_id": str(approval.id),
        }
        return await self.post("/contain", payload)
