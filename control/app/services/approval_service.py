from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.models.incident import ApprovalCreate, ApprovalDecision, ApprovalRecord, ApprovalStatus
from app.state.state_manager import StateManager


class ApprovalService:
    def __init__(self, store: StateManager) -> None:
        self.store = store

    def request_approval(self, request: ApprovalCreate) -> ApprovalRecord:
        if self.store.get_incident(request.incident_id) is None:
            raise ValueError(f"Unknown incident id: {request.incident_id}")
        record = ApprovalRecord(id=uuid4(), **request.model_dump())
        self.store.save_approval(record)
        return record

    def review_approval(self, approval_id: UUID, decision: ApprovalDecision) -> ApprovalRecord:
        current = self.store.get_approval(approval_id)
        if current is None:
            raise KeyError(approval_id)
        if current.status != ApprovalStatus.PENDING:
            raise ValueError("Approval request has already been reviewed")

        updated = current.model_copy(
            update={
                "status": decision.status,
                "reviewer": decision.reviewer,
                "reviewed_at": datetime.now(timezone.utc),
            }
        )
        if not self.store.update_pending_approval(updated):
            raise ValueError("Approval request has already been reviewed")
        return updated
