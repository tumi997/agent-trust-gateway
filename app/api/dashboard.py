"""Executive dashboard and control plane: stats API, agent-management API, and the single-file UI."""

import logging
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, Iterator

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy.exc import SQLAlchemyError

from app.core.audit import AuditLedger, get_ledger
from app.core.config import Settings, get_settings
from app.core.errors import AUDIT_UNAVAILABLE, GatewayError
from app.core.registry import (
    AGENT_ALREADY_EXISTS,
    AGENT_NOT_FOUND,
    REGISTRY_UNAVAILABLE,
    AgentAlreadyExistsError,
    AgentRegistry,
    get_registry,
)
from app.core.trust import authenticate_admin

logger = logging.getLogger("gateway.dashboard")
router = APIRouter(tags=["dashboard"])

_INDEX_HTML = Path(__file__).resolve().parent.parent / "static" / "index.html"
_RECENT_ENTRIES = 15


async def require_admin(request: Request, settings: Settings = Depends(get_settings)) -> None:
    """Dependency, so a bad admin key is rejected (401) before any request body is validated."""
    authenticate_admin(request.headers.get("x-admin-key"), settings)


# --------------------------------------------------------------------------- #
# UI + stats
# --------------------------------------------------------------------------- #
@router.get("/dashboard", include_in_schema=False, response_class=HTMLResponse)
async def dashboard_page() -> HTMLResponse:
    """Serve the UI. The page is public static HTML (it holds no data); everything sensitive
    comes from the admin APIs, which require X-Admin-Key.

    The ledger and registry contain client-influenced strings (e.g. the requested model name), so
    the page ships with a strict per-request-nonce CSP as defence in depth on top of the UI
    rendering everything via textContent.
    """
    nonce = secrets.token_urlsafe(16)
    html = _INDEX_HTML.read_text(encoding="utf-8").replace("__CSP_NONCE__", nonce)
    return HTMLResponse(
        html,
        headers={
            "Content-Security-Policy": (
                "default-src 'none'; "
                f"script-src 'nonce-{nonce}'; "
                f"style-src 'nonce-{nonce}'; "
                "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            ),
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@router.get("/v1/dashboard/stats")
async def dashboard_stats(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    ledger: AuditLedger = Depends(get_ledger),
) -> dict[str, Any]:
    """Admin-only KPIs computed from the audit ledger."""
    authenticate_admin(request.headers.get("x-admin-key"), settings)
    try:
        stats = await ledger.get_stats(recent=_RECENT_ENTRIES)
    except SQLAlchemyError as exc:
        logger.error(
            "dashboard_stats_failed",
            extra={"fields": {"event": "dashboard_stats_failed", "error": type(exc).__name__}},
        )
        raise GatewayError(
            503, "Audit ledger is unavailable", "service_unavailable_error", AUDIT_UNAVAILABLE
        )
    response.headers["Cache-Control"] = "no-store"
    return stats


# --------------------------------------------------------------------------- #
# Agent management API
# --------------------------------------------------------------------------- #
ModelName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Budget = Annotated[float, Field(ge=0, allow_inf_nan=False)]
ModelList = Annotated[list[ModelName], Field(min_length=1, max_length=50)]


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo'd field name is an error, not silently ignored

    agent_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{3,64}$")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    daily_budget_usd: Budget | None = None  # default: the global DEFAULT_DAILY_BUDGET_USD
    allowed_models: ModelList | None = None  # default: the global ALLOWED_MODELS


class AgentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    daily_budget_usd: Budget | None = None
    allowed_models: ModelList | None = None
    is_active: bool | None = None  # False = kill switch, True = restore

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "AgentUpdate":
        if self.daily_budget_usd is None and self.allowed_models is None and self.is_active is None:
            raise ValueError("provide at least one of daily_budget_usd, allowed_models, is_active")
        return self


def _require_registry(registry: AgentRegistry | None) -> AgentRegistry:
    if registry is None:
        raise GatewayError(
            503, "Agent registry is not configured", "service_unavailable_error", REGISTRY_UNAVAILABLE
        )
    return registry


@contextmanager
def _registry_errors() -> Iterator[None]:
    try:
        yield
    except SQLAlchemyError as exc:
        logger.error(
            "agent_registry_failed",
            extra={"fields": {"event": "agent_registry_failed", "error": type(exc).__name__}},
        )
        raise GatewayError(
            503, "Agent registry is unavailable", "service_unavailable_error", REGISTRY_UNAVAILABLE
        )


@router.get("/v1/admin/agents", dependencies=[Depends(require_admin)])
async def list_agents(
    response: Response, registry: AgentRegistry | None = Depends(get_registry)
) -> dict[str, Any]:
    """Every registered agent. Never includes key_hash."""
    reg = _require_registry(registry)
    with _registry_errors():
        agents = await reg.list_agents()
    response.headers["Cache-Control"] = "no-store"
    return {"agents": [agent.public() for agent in agents]}


@router.post("/v1/admin/agents", status_code=201, dependencies=[Depends(require_admin)])
async def create_agent(
    body: AgentCreate,
    response: Response,
    settings: Settings = Depends(get_settings),
    registry: AgentRegistry | None = Depends(get_registry),
) -> dict[str, Any]:
    """Register an agent and return its secret key. This response is the only time the plaintext
    key exists: the database stores a SHA-256 digest."""
    reg = _require_registry(registry)
    budget = body.daily_budget_usd if body.daily_budget_usd is not None else settings.default_daily_budget_usd
    models = body.allowed_models if body.allowed_models is not None else list(settings.allowed_models)
    try:
        with _registry_errors():
            record, api_key = await reg.create(
                agent_id=body.agent_id,
                name=body.name,
                daily_budget_usd=budget,
                allowed_models=models,
            )
    except AgentAlreadyExistsError:
        raise GatewayError(
            409, f"Agent '{body.agent_id}' already exists", "invalid_request_error", AGENT_ALREADY_EXISTS
        )
    except ValueError as exc:
        raise GatewayError(400, str(exc), "invalid_request_error", "INVALID_AGENT_SPEC")

    logger.info(
        "agent_registered",
        extra={
            "fields": {
                "event": "agent_registered",
                "agent_id": record.agent_id,
                "daily_budget_usd": record.daily_budget_usd,
                "allowed_models": record.allowed_models,
            }
        },
    )
    response.headers["Cache-Control"] = "no-store"  # the body contains a secret
    return {**record.public(), "api_key": api_key}


@router.patch("/v1/admin/agents/{agent_id}", dependencies=[Depends(require_admin)])
async def update_agent(
    agent_id: str,
    body: AgentUpdate,
    response: Response,
    registry: AgentRegistry | None = Depends(get_registry),
) -> dict[str, Any]:
    """Change an agent's budget or models, or flip `is_active` (instant kill switch / restore).
    Takes effect on the agent's very next request."""
    reg = _require_registry(registry)
    with _registry_errors():
        record = await reg.update(
            agent_id,
            daily_budget_usd=body.daily_budget_usd,
            allowed_models=body.allowed_models,
            is_active=body.is_active,
        )
    if record is None:
        raise GatewayError(
            404, f"Agent '{agent_id[:64]}' is not registered", "invalid_request_error", AGENT_NOT_FOUND
        )
    logger.info(
        "agent_updated",
        extra={
            "fields": {
                "event": "agent_updated",
                "agent_id": record.agent_id,
                "changed": sorted(body.model_dump(exclude_none=True)),
                "is_active": record.is_active,
            }
        },
    )
    response.headers["Cache-Control"] = "no-store"
    return record.public()