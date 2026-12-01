from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.config import SERVICE_NAME, SERVICE_VERSION
from app.api.health_routes import router as health_router
from app.api.investigation_routes import (
    router as investigation_router
)
from app.utils.assets_loader import load_assets
import logging

logging.basicConfig(
    level=logging.INFO,
    format=(
        "%(asctime)s | "
        "%(levelname)s | "
        "%(name)s | "
        "%(message)s"
    )
)
@asynccontextmanager
async def lifespan(app: FastAPI):

    assets = load_assets()

    print(f"Loaded {len(assets)} city components")

    yield


app = FastAPI(
    title=SERVICE_NAME,
    version=SERVICE_VERSION,
    description=(
        "Cyber incident investigation service "
        "for smart city infrastructure"
    ),
    lifespan=lifespan
)


app.include_router(health_router)
app.include_router(investigation_router)