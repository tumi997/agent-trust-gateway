from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Built-in dev/test credential so local runs and tests work out of the box.
# The app logs a warning at startup while this mapping is still the active one.
DEFAULT_AGENT_KEYS: dict[str, str] = {"agent-test-001": "sk-agent-secret-001"}


class Settings(BaseSettings):
    sandbox_max_keys_per_day: int = 100
    sandbox_allowed_models: list[str] = ["gpt-4o-mini"]
    sandbox_global_daily_cap_usd: float = 25.0
    sandbox_daily_budget_usd: float = 0.50
    sandbox_keys_per_ip_per_day: int = 3
    trusted_proxy_hops: int = 1
    """Gateway configuration, loaded from environment variables / .env."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "AegisAgent — AI Agent Trust & FinOps Gateway"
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

    # --- Trust (Module 3) ---
    # AGENT_KEYS_JSON='{"agent-id": "secret-key", ...}' (parsed from JSON by pydantic-settings).
    agent_keys_json: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_AGENT_KEYS))
    # Protects GET /v1/audit/verify. Unset = the admin endpoint is disabled (503), never open.
    admin_api_key: SecretStr | None = None
    # ALLOWED_MODELS='["gpt-4o", "gpt-4o-mini"]'. Exact, case-sensitive match.
    allowed_models: list[str] = Field(default_factory=lambda: ["gpt-4o", "gpt-4o-mini"])

    # --- Audit ledger (Module 3) ---
    # Swap to e.g. postgresql+asyncpg://user:pass@host:5432/gateway for production.
    pilot_contact_email: str = "pilot@agenttrust.dev"
    database_url: str = "sqlite+aiosqlite:///./audit_ledger.db"

    @field_validator("agent_keys_json")
    @classmethod
    def _no_empty_ids_or_keys(cls, value: dict[str, str]) -> dict[str, str]:
        if any(not agent_id or not key for agent_id, key in value.items()):
            raise ValueError("AGENT_KEYS_JSON must not contain empty agent IDs or empty keys")
        return value

    @field_validator("database_url")
    @classmethod
    def _use_async_postgres_driver(cls, value: str) -> str:
        """Render and Railway hand out postgres:// or postgresql:// URLs; SQLAlchemy needs the
        asyncpg driver spelled out. asyncpg also spells TLS `ssl=`, not libpq's `sslmode=`."""
        for scheme in ("postgres://", "postgresql://"):
            if value.startswith(scheme):
                value = "postgresql+asyncpg://" + value[len(scheme):]
                break
        if value.startswith("postgresql+asyncpg://") and "?" in value:
            base, query = value.split("?", 1)
            value = base + "?" + query.replace("sslmode=", "ssl=")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]