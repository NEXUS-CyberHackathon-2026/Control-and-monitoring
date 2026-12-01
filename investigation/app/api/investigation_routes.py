import logging

from fastapi import APIRouter, HTTPException

from app.models.incident import InvestigationRequest
from app.models.investigation import InvestigationReport

from app.services.investigation_service import (
    run_investigation
)


router = APIRouter()

logger = logging.getLogger(__name__)


@router.post(
    "/investigate",
    response_model=InvestigationReport
)
def investigate(
    request: InvestigationRequest
) -> InvestigationReport:

    try:

        return run_investigation(request)

    except Exception:

        logger.exception(
            "Investigation failed: %s",
            request.incident_id
        )

        raise HTTPException(
            status_code=500,
            detail="Investigation failed"
        )