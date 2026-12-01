"""כלים משותפים לבדיקות: נתיבים לערכה וטעינת קבצי דוגמה."""
import json
from pathlib import Path
from typing import Any

import pytest

KIT_DIR = Path(__file__).resolve().parents[1] / "NEXUS-starter-kit"
CONTRACTS_DIR = KIT_DIR / "contracts"
ASSETS_PATH = KIT_DIR / "assets.json"


def read_example(file_name: str) -> dict[str, Any]:
    """קורא קובץ דוגמה ישירות מהדיסק, כדי להשוות אליו את תשובת השרת."""
    return json.loads((CONTRACTS_DIR / file_name).read_text(encoding="utf-8"))


@pytest.fixture
def broken_contracts_dir(tmp_path: Path) -> Path:
    """תיקיית contracts עם קובץ JSON פגום, לבדיקת טיפול בשגיאות."""
    for name in ("07_options.json", "09_recovery.json"):
        (tmp_path / name).write_text("{ this is not json", encoding="utf-8")
    return tmp_path
