import logging
from contextlib import AsyncExitStack, asynccontextmanager

import httpx
from fastapi import FastAPI
from redis import asyncio as aioredis

from app.api import dashboard, proxy
from app.core.audit import AuditLedger
from app.core.config import DEFAULT_AGENT_KEYS, Settings, get_settings
from app.core.errors import GatewayError, gateway_error_handler
from app.core.finops import REDIS_ERRORS
from app.core.logging import setup_logging
from app.core.registry import AgentRegistry

logger = logging.getLogger("gateway.main")


def _warn_on_insecure_defaults(settings: Settings) -> None:
    if settings.agent_keys_json == DEFAULT_AGENT_KEYS:
        logger.warning(
            "default_agent_keys_active",
            extra={"fields": {"detail": "AGENT_KEYS_JSON is unset: the built-in dev credential is accepted"}},
        )
    if settings.admin_api_key is None:
        logger.warning(
            "admin_api_disabled",
            extra={"fields": {"detail": "ADMIN_API_KEY is unset: /v1/audit/verify returns 503"}},
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()

    # AsyncExitStack: whatever has been opened is closed in reverse order, even if a later
    # startup step fails (e.g. Redis is up but the audit database is not).
    async with AsyncExitStack() as stack:
        # Redis first: if it is required and unreachable we abort before opening anything else.
        redis_client = aioredis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=settings.redis_socket_timeout_seconds,
            socket_timeout=settings.redis_socket_timeout_seconds,
        )
        stack.push_async_callback(redis_client.aclose)
        try:
            await redis_client.ping()
        except REDIS_ERRORS as exc:
            if not settings.redis_fail_open:
                raise RuntimeError(f"Cannot reach Redis at startup: {exc}") from exc
            logger.warning(
                "redis_unavailable_at_startup_fail_open", extra={"fields": {"error": str(exc)}}
            )
        app.state.redis = redis_client

        # Audit ledger: creates its table; startup fails if the database is unreachable.
        # It gets the Redis client so it can publish the head-hash anchor after every write.
        ledger = AuditLedger(settings.database_url, redis=redis_client)
        stack.push_async_callback(ledger.close)
        await ledger.init()
        app.state.audit_ledger = ledger

        # Agent registry: same database, its own table. Backs live auth, revocation and per-agent policy.
        registry = AgentRegistry(settings.database_url)
        stack.push_async_callback(registry.close)
        await registry.init()
        app.state.agent_registry = registry

        # One shared connection pool to the upstream provider for the whole process.
        http_client = httpx.AsyncClient(
            base_url=settings.openai_base_url,
            timeout=httpx.Timeout(settings.upstream_timeout_seconds, connect=10.0),
            limits=httpx.Limits(
                max_connections=settings.max_connections,
                max_keepalive_connections=settings.max_connections // 2,
            ),
        )
        stack.push_async_callback(http_client.aclose)
        app.state.http_client = http_client

        _warn_on_insecure_defaults(settings)
        yield


def create_app() -> FastAPI:
    settings = get_settings()  # fails fast if OPENAI_API_KEY is missing
    setup_logging(settings.log_level)

    app = FastAPI(title=settings.app_name, version="0.5.0", lifespan=lifespan)
    app.add_exception_handler(GatewayError, gateway_error_handler)
    app.include_router(proxy.router)
    app.include_router(dashboard.router)

    @app.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()