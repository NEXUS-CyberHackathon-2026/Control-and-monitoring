from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    parser_service_url: str | None = None
    detect_service_url: str | None = None
    investigate_service_url: str | None = None
    contain_service_url: str | None = None
    recover_service_url: str | None = None
    generator_service_url: str | None = None
    service_timeout_seconds: float = Field(default=5.0, gt=0)
    assets_file: str = "assets.json"
    detection_window_minutes: int = Field(default=5, gt=0)
    recovery_attempt_limit: int = Field(default=3, gt=0)
    # B1: כמה ניתוחי זיהוי מלאים לשמור בזיכרון (ניתוח מלא יכול להיות עשרות KB)
    analysis_retention_alerts: int = Field(default=1000, gt=0)   # זיהויים attack/fault
    analysis_retention_normal: int = Field(default=300, gt=0)    # זיהויים normal (האחרונים)
    detection_history_limit: int = Field(default=100_000, gt=0)
    # B2: קיבוץ אירועים – זיהוי חדש מצורף לאירוע פתוח רק אם הוא בתוך החלון הזה מהפעילות האחרונה בו
    incident_merge_window_minutes: float = Field(default=5, gt=0)
    incident_merge_min_evidence_overlap: float = Field(default=0.25, ge=0, le=1)


@lru_cache
def get_settings() -> Settings:
    return Settings()
