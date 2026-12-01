from fastapi import APIRouter

from app.config import SERVICE_NAME, SERVICE_VERSION
from app.utils.assets_loader import load_assets


router = APIRouter()


@router.get("/health")
def health_check():

    assets = load_assets()

    return {
        "status": "ok",
        "service": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "loaded_components": len(assets)
    }