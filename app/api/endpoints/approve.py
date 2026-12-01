from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.dependencies import get_approval_service
from app.models.incident import ApprovalCreate, ApprovalDecision, ApprovalRecord
from app.services.approval_service import ApprovalService

router = APIRouter()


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
