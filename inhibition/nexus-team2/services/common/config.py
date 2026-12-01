"""
הגדרות משותפות: נתיבים, פורטים וכתובות.

כל ערך אפשר לדרוס עם משתנה סביבה (Environment Variable),
כדי שבזמן האינטגרציה לא נצטרך לשנות קוד.
"""
import os
from dataclasses import dataclass
from pathlib import Path

# תיקיית השורש של הפרויקט: services/common/config.py -> שלוש רמות למעלה
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_KIT_DIR: Path = PROJECT_ROOT / "NEXUS-starter-kit"


@dataclass(frozen=True)
class Settings:
    kit_dir: Path          # תיקיית ערכת ההתחלה
    contracts_dir: Path    # תיקיית קבצי הדוגמה
    assets_path: Path      # מפת הרכיבים המשותפת
    host: str
    port: int
    gen_url: str           # כתובת המחולל
    gen_dry_run: bool      # True = לא שולחים פעולות למחולל באמת


def load_settings(default_port: int) -> Settings:
    """בונה הגדרות ממשתני סביבה, עם ברירות מחדל שעובדות מקומית."""
    kit_dir = Path(os.getenv("NEXUS_KIT_DIR", str(DEFAULT_KIT_DIR)))
    return Settings(
        kit_dir=kit_dir,
        contracts_dir=Path(os.getenv("NEXUS_CONTRACTS_DIR", str(kit_dir / "contracts"))),
        assets_path=Path(os.getenv("NEXUS_ASSETS_PATH", str(kit_dir / "assets.json"))),
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", str(default_port))),
        gen_url=os.getenv("GEN_URL", "http://127.0.0.1:8001"),
        gen_dry_run=os.getenv("GEN_DRY_RUN", "1").strip().lower() not in ("0", "false", "no"),
    )
