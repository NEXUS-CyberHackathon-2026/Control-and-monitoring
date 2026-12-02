
"""
שכבת ה-API של רכיב 6, התאוששות (recover).
"""

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException

from services.common.config import load_settings
from services.common.loader import load_assets, load_contract
from services.common.schemas import RecoverRequest
from services.common.validation import ensure_known_components
from services.recover.service import RecoverService
from services.recover.ai_advisor import advisor_from_env, enrich


SERVICE_NAME = "recover"
DEFAULT_PORT = 8006


def create_app(contracts_dir: Path | None = None, assets_path: Path | None = None) -> FastAPI:
    """בונה את האפליקציה וטוען את הקבצים פעם אחת."""

    settings = load_settings(DEFAULT_PORT)
    contracts_dir = contracts_dir or settings.contracts_dir
    assets_path = assets_path or settings.assets_path

    service = RecoverService(
        assets=load_assets(assets_path),
        recovery_contract=load_contract(contracts_dir, "09_recovery.json"),
    )

    advisor = advisor_from_env()

    known_ids = set(service.assets)

    app = FastAPI(title="NEXUS - Recovery (recover)", version="0.2.0")
    app.state.service = service

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"service": SERVICE_NAME, "status": "ok"}

    @app.post("/recover")
    def recover(request: RecoverRequest) -> dict[str, Any]:
        ensure_known_components(
            [item.component_id for item in request.component_status]
            + [request.investigation.entry_point, *request.investigation.affected_components]
            + [action.target for action in request.applied_actions], known_ids
        )

        if request.investigation.incident_id != request.incident_id or any(
            a.incident_id != request.incident_id for a in request.applied_actions
        ):
            raise HTTPException(422, "Mismatched incident_id")

        ids = [item.component_id for item in request.component_status]

        if len(ids) != len(set(ids)):
            raise HTTPException(422, "Duplicate component_status component_id")

        return enrich(service.plan_recovery(request), advisor)

    return app
