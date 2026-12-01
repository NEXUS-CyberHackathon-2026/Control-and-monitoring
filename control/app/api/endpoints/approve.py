from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.dependencies import get_approval_service, get_orchestration_service
from app.clients.base_client import ServiceIntegrationError
from app.models.contracts import ActionApproval, AppliedAction
from app.models.incident import ApprovalCreate, ApprovalDecision, ApprovalRecord
from app.services.approval_service import ApprovalService
from app.services.orchestration_service import OrchestrationService

router = APIRouter()
control_router = APIRouter()


@control_router.post("/approve", response_model=AppliedAction)
async def approve_action(
    approval: ActionApproval,
    service: OrchestrationService = Depends(get_orchestration_service),
) -> AppliedAction:
    try:
        return await service.approve_action(approval)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ServiceIntegrationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post("", response_model=ApprovalRecord, status_code=status.HTTP_201_CREATED)
def request_approval(
    request: ApprovalCreate,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    try:
        return service.request_approval(request)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.patch("/{approval_id}", response_model=ApprovalRecord)
def review_approval(
    approval_id: UUID,
    decision: ApprovalDecision,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    try:
        return service.review_approval(approval_id, decision)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
