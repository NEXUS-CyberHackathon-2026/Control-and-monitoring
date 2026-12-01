"""הרצה: python -m services.recover"""
import logging

import uvicorn

from services.common.config import load_settings
from services.recover.main import DEFAULT_PORT, create_app

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    settings = load_settings(DEFAULT_PORT)
    uvicorn.run(create_app(), host=settings.host, port=settings.port)
