from fastapi import APIRouter, Depends, HTTPException, status

from app.api.dependencies import get_orchestration_service
from app.clients.base_client import ServiceIntegrationError
from app.models.contracts import RawRecord
from app.services.orchestration_service import OrchestrationService

router = APIRouter()


@router.post("/ingest")
async def ingest(
    records: RawRecord | list[RawRecord],
    service: OrchestrationService = Depends(get_orchestration_service),
) -> dict[str, str]:
    batch = records if isinstance(records, list) else [records]
    if not batch:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one raw record is required",
        )
    try:
        for record in batch:
            await service.ingest(record)
    except ServiceIntegrationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return {"status": "ok"}
