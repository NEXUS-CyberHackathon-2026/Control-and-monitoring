import pytest

from engine.detection_engine import DetectionEngine


@pytest.fixture(scope="session")
def engine() -> DetectionEngine:
    """מנוע אחד עם הקבצים האמיתיים (נטען פעם אחת לכל הבדיקות)."""
    return DetectionEngine.from_config()
