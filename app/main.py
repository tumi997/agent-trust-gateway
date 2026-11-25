from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from app.api import proxy
from app.core.config import get_settings
from app.core.errors import GatewayError, gateway_error_handler
from app.core.logging import setup_logging


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    # One shared connection pool for the whole process.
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


def create_app() -> FastAPI:
    settings = get_settings()  # fails fast if OPENAI_API_KEY is missing
    setup_logging(settings.log_level)

    app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)
    app.add_exception_handler(GatewayError, gateway_error_handler)
    app.include_router(proxy.router)

    @app.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()