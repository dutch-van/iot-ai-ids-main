"""Environment-based configuration for the backend service."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "IoT AI IDS Backend"
    app_version: str = "0.1.0"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    log_level: str = "INFO"

    # Defaults to local SQLite when DATABASE_URL is not provided
    database_url: str = "sqlite:///./iot_ids_local.db"
    model_path: str = "models/artifacts"
    binary_model_path: str | None = None
    data_source: Literal["live", "replay"] = "live"
    live_feature_compatibility_approved: bool = False

    # Bearer token required for alert status mutations
    operator_token: str = Field(default="lab-operator", alias="IDS_OPERATOR_TOKEN")
    cors_origins: str = "http://localhost:8501,http://127.0.0.1:8501"

    alert_dedup_window_seconds: int = 60
    max_batch_size: int = 500
    max_ws_queue_size: int = 500

    @property
    def model_dir(self) -> Path:
        return Path(self.model_path)

    @property
    def binary_model_dir(self) -> Path | None:
        if self.binary_model_path is None or not self.binary_model_path.strip():
            return None
        return Path(self.binary_model_path)

    @property
    def parsed_cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance for the current process."""
    return Settings()
