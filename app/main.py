import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from redis import asyncio as aioredis

from app.api import proxy
from app.core.config import get_settings
from app.core.errors import GatewayError, gateway_error_handler
from app.core.finops import REDIS_ERRORS
from app.core.logging import setup_logging

logger = logging.getLogger("gateway.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()

    # Redis first: if it is required and unreachable we abort startup before opening anything else.
    redis_client = aioredis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_connect_timeout=settings.redis_socket_timeout_seconds,
        socket_timeout=settings.redis_socket_timeout_seconds,
    )
    try:
        await redis_client.ping()
    except REDIS_ERRORS as exc:
        if not settings.redis_fail_open:
            await redis_client.aclose()
            raise RuntimeError(f"Cannot reach Redis at startup: {exc}") from exc
        logger.warning("redis_unavailable_at_startup_fail_open", extra={"fields": {"error": str(exc)}})
    app.state.redis = redis_client

    # One shared connection pool to the upstream provider for the whole process.
    app.state.http_client = httpx.AsyncClient(
        base_url=settings.openai_base_url,
        timeout=httpx.Timeout(settings.upstream_timeout_seconds, connect=10.0),
        limits=httpx.Limits(
            max_connections=settings.max_connections,
            max_keepalive_connections=settings.max_connections // 2,
        ),
    )
    try:
        yield
    finally:
        await app.state.http_client.aclose()
        await redis_client.aclose()


def create_app() -> FastAPI:
    settings = get_settings()  # fails fast if OPENAI_API_KEY is missing
    setup_logging(settings.log_level)

    app = FastAPI(title=settings.app_name, version="0.2.0", lifespan=lifespan)
    app.add_exception_handler(GatewayError, gateway_error_handler)
    app.include_router(proxy.router)

    @app.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()