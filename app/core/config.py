from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Gateway configuration, loaded from environment variables / .env."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "AI Agent Trust & FinOps Gateway"
    log_level: str = "INFO"

    # Upstream provider. The key is required: the app fails fast at startup without it.
    openai_api_key: SecretStr
    openai_base_url: str = "https://api.openai.com/v1"
    upstream_timeout_seconds: float = 120.0
    max_connections: int = 200


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]s