from pathlib import Path

import pytest

import config
from engine.detection_engine import DetectionEngine

# baseline ידני קבוע לבדיקות היחידה: הספים בבדיקות (למשל "pk-01 מדווח כל 300 שניות") מבוססים עליו,
# כך שלמידה מחדש של data/baseline_data.json מה-Generator לא שוברת אותן.
MANUAL_BASELINE = Path(__file__).parent / "fixtures" / "baseline_manual.json"


@pytest.fixture(scope="session")
def engine() -> DetectionEngine:
    """מנוע אחד עם החוקים האמיתיים ו-baseline ידני קבוע (נטען פעם אחת לכל הבדיקות)."""
    return DetectionEngine.from_config(baseline_path=MANUAL_BASELINE)


@pytest.fixture(scope="session")
def live_engine() -> DetectionEngine:
    """המנוע בדיוק כמו בשרת – עם data/baseline_data.json שנלמד מה-Generator."""
    return DetectionEngine.from_config(baseline_path=config.BASELINE_PATH)
