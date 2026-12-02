"""
שכבת ה-API של רכיב 5, בלימה (contain).
כאן רק מקבלים בקשה, מאמתים, וקוראים ל-ContainService.
"""
import os
import secrets
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from services.common.config import load_settings
from services.common.loader import load_assets, load_contract
from services.common.schemas import Finding, Investigation
from services.common.validation import ensure_known_components
from services.contain.gen_client import GenClient
from services.contain.ai_advisor import advisor_from_env
from services.contain.policy import DEFAULT_POLICY
from services.contain.service import ContainService, ApprovalRejected, ExecutionNotAllowed
from services.contain.models import Approve
from services.contain.persistence import PersistenceError

SERVICE_NAME = "contain"
DEFAULT_PORT = 8005


def create_app(contracts_dir: Path | None = None, assets_path: Path | None = None,
               db_path: Path | None = None, single_proposal: bool = False) -> FastAPI:
    """
    בונה את האפליקציה. הקבצים נטענים כאן, פעם אחת.
    אפשר להעביר נתיבים אחרים, וזה מה שמאפשר לבדיקות לדמות קבצים חסרים.
    """
    settings = load_settings(DEFAULT_PORT)
    contracts_dir = contracts_dir or settings.contracts_dir
    assets_path = assets_path or settings.assets_path

    advisor = advisor_from_env()
    service = ContainService(
        assets=load_assets(assets_path),
        options_contract=load_contract(contracts_dir, "07_options.json"),
        gen_client=GenClient(settings.gen_url, dry_run=settings.gen_dry_run),
        ai_advisor=advisor,
        db_path=db_path,
        # כמה חלופות לבחירת המפעיל (בידוד מול כיבוי וכו'), עם המלצה אחת מסומנת
        single_proposal=single_proposal,
        # G5 אושר מול המחולל: בידוד mgmt-01 מנתק את התוקף לגמרי (gen.py: isolate משתיק את mgmt-01)
        policy=replace(DEFAULT_POLICY, full_stop_model_approved=True,
                       **({"ai_timeout_sec": 12.0} if advisor else {})),
    )
    known_ids = set(service.assets)

    app = FastAPI(title="NEXUS - Containment (contain)", version="0.2.0")
    app.state.service = service  # נגיש לבדיקות

    @app.exception_handler(PersistenceError)
    async def persistence_error(request: Request, exc: PersistenceError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": "Containment storage unavailable; investigate and restart"})

    @app.get("/health")
    def health() -> dict[str, str]:
        service.store.all()  # fail health check if the store has failed
        return {"service": SERVICE_NAME, "status": "ok"}

    @app.post("/contain/finding")
    def receive_finding(finding: Finding) -> dict[str, str]:
        ensure_known_components([finding.component_id], known_ids)
        service.handle_finding(finding)
        return {"status": "ok"}

    @app.post("/contain")
    def contain(investigation: Investigation) -> dict[str, Any]:
        ensure_known_components(
            [investigation.entry_point, *investigation.affected_components], known_ids
        )
        return service.build_options(investigation)

    # Provisional HTTP integration: only dry-run, explicitly enabled by a shared token.
    approval_token = os.getenv("NEXUS_APPROVAL_TOKEN", "")

    def require_demo_token(token: str | None) -> None:
        if not approval_token or not service.gen_client.dry_run:
            raise HTTPException(503, "Approval demo is disabled")
        if not token or not secrets.compare_digest(token.encode(), approval_token.encode()):
            raise HTTPException(401, "Invalid approval token")

    @app.get("/contain/{incident_id}/options/{option_id}/version")
    def option_version(incident_id: str, option_id: str,
                       x_approval_token: str | None = Header(default=None)) -> dict[str, str]:
        require_demo_token(x_approval_token)
        try:
            version = service.get_option_version(incident_id, option_id)
        except ExecutionNotAllowed as exc:
            raise HTTPException(404, str(exc)) from exc
        return {"option_version": version}

    @app.post("/contain/approve")
    def approve(body: Approve, x_option_version: str = Header(min_length=1),
                x_approval_token: str | None = Header(default=None)) -> dict[str, Any]:
        require_demo_token(x_approval_token)
        try:
            service.receive_approval(body, source="ctrl", option_version=x_option_version)
            record = service.execute_option(body.incident_id, body.option_id)
        except (ApprovalRejected, ExecutionNotAllowed) as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"action": record.action.model_dump(), "status": record.status,
                "result": record.result.model_dump() if record.result else None}

    return app
