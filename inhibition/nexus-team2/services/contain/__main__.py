"""הרצה: python -m services.contain"""
import logging
import os
from pathlib import Path

import uvicorn

from services.common.config import load_settings, PROJECT_ROOT
from services.contain.main import DEFAULT_PORT, create_app

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    settings = load_settings(DEFAULT_PORT)
    configured = os.getenv("NEXUS_CONTAIN_DB")
    db_path = Path(configured) if configured else (
        PROJECT_ROOT / "data" / "contain-demo.sqlite3" if settings.gen_dry_run else None)
    if db_path is not None:
        logging.info("Containment demo SQLite: %s", db_path.resolve())
    uvicorn.run(create_app(db_path=db_path), host=settings.host, port=settings.port)
