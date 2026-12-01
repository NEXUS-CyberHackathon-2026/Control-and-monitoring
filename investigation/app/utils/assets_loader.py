import json
from functools import lru_cache

from pydantic import BaseModel

from app.config import ASSETS_PATH


class Asset(BaseModel):
    component_id: str
    type: str
    zone: str
    ip: str
    services: list[str]
    depends_on: list[str]
    fallback: str | None = None


@lru_cache(maxsize=1)
def load_assets() -> dict[str, Asset]:

    with open(ASSETS_PATH, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, list) or not data:
        raise ValueError("Invalid or empty assets file")

    assets = {}

    for item in data:
        asset = Asset.model_validate(item)

        if asset.component_id in assets:
            raise ValueError(
                f"Duplicate component: {asset.component_id}"
            )

        assets[asset.component_id] = asset

    for asset in assets.values():
        for dependency in asset.depends_on:
            if dependency not in assets:
                raise ValueError(
                    f"Unknown dependency: {dependency}"
                )

    return assets