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
    # תקיפה: מחכים שיגיע שינוי (CONFIG_CHANGE/CONTENT_CHANGE) לפני שליחה למחקר, אבל לא יותר מזה
    investigate_max_wait_seconds: int = Field(default=180, gt=0)
    # אחרי השינוי האחרון מחכים עוד קצת: שינויים של אותה תקיפה מגיעים כמה אירועים אחד אחרי השני (רמזור, ואז שלט)
    investigate_settle_seconds: int = Field(default=3, ge=0)


@lru_cache
def get_settings() -> Settings:
    return Settings()
