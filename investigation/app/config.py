from pathlib import Path

# Service information
SERVICE_NAME = "NEXUS Investigation Service"
SERVICE_VERSION = "1.0.0"

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_PATH = BASE_DIR / "assets.json"

# Server configuration
HOST = "0.0.0.0"
PORT = 8004
CORRELATION_WINDOW_SECONDS = 300
CORRELATION_MIN_SCORE = 3
CRITICAL_SERVICES = {
    "emergency_priority"
}