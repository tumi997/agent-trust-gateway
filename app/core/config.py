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

    # --- Upstream provider (the key is required: the app fails fast without it) ---
    openai_api_key: SecretStr
    openai_base_url: str = "https://api.openai.com/v1"
    upstream_timeout_seconds: float = 120.0
    max_connections: int = 200

    # --- Redis (Module 2) ---
    redis_url: str = "redis://localhost:6379/0"
    redis_socket_timeout_seconds: float = 2.0
    # False (default): if Redis is down, FinOps checks fail closed with 503.
    # True: log an error and let the request through unchecked.
    redis_fail_open: bool = False

    # --- Runaway loop circuit breaker (Module 2) ---
    loop_breaker_max_repeats: int = 5  # the (max_repeats + 1)th identical request is blocked
    loop_breaker_window_seconds: int = 30

    # --- Daily spend gatekeeper (Module 2) ---
    default_daily_budget_usd: float = 10.00

    # USD per 1,000 tokens. Verify against OpenAI's current price list before relying on these.
    price_gpt_4o_input_per_1k: float = 0.0025
    price_gpt_4o_output_per_1k: float = 0.01
    price_gpt_4o_mini_input_per_1k: float = 0.00015
    price_gpt_4o_mini_output_per_1k: float = 0.0006

    # --- Hardening ---
    max_request_body_bytes: int = 5 * 1024 * 1024  # 5 MB
    max_sse_buffer_bytes: int = 1024 * 1024  # 1 MB


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]