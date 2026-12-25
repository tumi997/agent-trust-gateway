"""Executive dashboard and control plane: stats API, agent-management API, and the single-file UI."""

import hashlib
import ipaddress
import logging
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone
from html import escape as html_escape
from pathlib import Path
from typing import Annotated, Any, Iterator

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy.exc import SQLAlchemyError

from app.core.audit import AuditLedger, get_ledger
from app.core.config import Settings, get_settings
from app.core.errors import AUDIT_UNAVAILABLE, GatewayError
from app.core.finops import REDIS_ERRORS, get_redis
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

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_INDEX_HTML = _STATIC_DIR / "index.html"
_LANDING_HTML = _STATIC_DIR / "landing.html"
_RECENT_ENTRIES = 15


async def require_admin(request: Request, settings: Settings = Depends(get_settings)) -> None:
    """Dependency, so a bad admin key is rejected (401) before any request body is validated."""
    authenticate_admin(request.headers.get("x-admin-key"), settings)


# --------------------------------------------------------------------------- #
# UI + stats
# --------------------------------------------------------------------------- #
def _page_response(
    page: Path,
    *,
    connect_src: str = "'self'",
    extra_directives: str = "",
    replacements: dict[str, str] | None = None,
) -> HTMLResponse:
    """Serve a static HTML page under a strict per-request-nonce CSP: no external origins, no inline
    handlers, and no scripts or styles without this response's nonce."""
    nonce = secrets.token_urlsafe(16)
    body = page.read_text(encoding="utf-8").replace("__CSP_NONCE__", nonce)
    for token, value in (replacements or {}).items():
        body = body.replace(token, value)
    csp = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        f"connect-src {connect_src}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    if extra_directives:
        csp += "; " + extra_directives
    return HTMLResponse(
        body,
        headers={
            "Content-Security-Policy": csp,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


@router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False, response_class=HTMLResponse)
async def landing_page(settings: Settings = Depends(get_settings)) -> HTMLResponse:
    """Public marketing page. Its only network call is a same-origin POST to /v1/sandbox/keys
    (connect-src 'self'); it loads nothing external, and the contact address is escaped before it
    is placed in the HTML."""
    return _page_response(
        _LANDING_HTML,
        connect_src="'self'",
        extra_directives="img-src data:",  # the inline SVG favicon
        replacements={"__PILOT_EMAIL__": html_escape(settings.pilot_contact_email.strip(), quote=True)},
    )


@router.get("/dashboard", include_in_schema=False, response_class=HTMLResponse)
async def dashboard_page() -> HTMLResponse:
    """Serve the admin UI. The page is public static HTML (it holds no data); everything sensitive
    comes from the admin APIs, which require X-Admin-Key.

    The ledger and registry contain client-influenced strings (e.g. the requested model name), so
    the page ships with a strict per-request-nonce CSP as defence in depth on top of the UI
    rendering everything via textContent.
    """
    return _page_response(_INDEX_HTML)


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
# Self-serve sandbox keys (public, unauthenticated, tightly capped)
# --------------------------------------------------------------------------- #
SANDBOX_AGENT_NAME = "Self-Serve Sandbox Agent"
SANDBOX_DAILY_LIMIT_USD = 0.50
SANDBOX_MODELS = ("gpt-4o-mini",)
SANDBOX_RATE_LIMITED = "SANDBOX_RATE_LIMITED"
SANDBOX_CAPACITY_REACHED = "SANDBOX_CAPACITY_REACHED"
SANDBOX_UNAVAILABLE = "SANDBOX_UNAVAILABLE"
_SANDBOX_WINDOW_SECONDS = 24 * 60 * 60
_SANDBOX_ID_ATTEMPTS = 3


def client_ip(forwarded_for: str | None, peer: str | None, trusted_hops: int) -> str:
    """The caller's address.

    With `trusted_hops` = N reverse proxies in front of the app, the real client is the Nth entry
    from the RIGHT of X-Forwarded-For: each trusted proxy appends the address it saw, while anything
    further left was written by the caller and can be forged. trusted_hops=0 ignores the header.
    """
    if trusted_hops > 0 and forwarded_for:
        parts = [part.strip() for part in forwarded_for.split(",") if part.strip()]
        if len(parts) >= trusted_hops:
            return parts[-trusted_hops]
    return peer or "unknown"


def _strip_port(token: str) -> str:
    if token.startswith("["):  # [v6]:port
        return token[1:].split("]", 1)[0]
    if token.count(":") == 1:  # v4:port (some proxies append the source port)
        return token.split(":", 1)[0]
    return token


def ip_bucket(ip: str) -> str:
    """Rate-limit bucket for an address: a hash (no raw IPs in Redis), with IPv6 collapsed to its /64
    so one subscriber can't dodge the limit by rotating through their delegated prefix."""
    ip = _strip_port(ip.strip())
    try:
        address = ipaddress.ip_address(ip)
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.version == 6:
            ip = str(ipaddress.ip_network(f"{address}/64", strict=False).network_address)
        else:
            ip = str(address)
    except ValueError:
        pass  # not an IP literal; use it as given
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()[:32]


async def _bump_counter(redis: Any, key: str, ttl_seconds: int) -> tuple[int, int]:
    """Atomically count one hit in a fixed window. SET NX EX creates the key with its TTL on the
    first hit only, so the window never slides and a counter can never exist without an expiry.
    Returns (count_including_this_hit, seconds_left)."""
    async with redis.pipeline(transaction=True) as pipe:
        pipe.set(key, 0, ex=ttl_seconds, nx=True)
        pipe.incr(key)
        pipe.ttl(key)
        _, count, remaining = await pipe.execute()
    return int(count), int(remaining)


async def _refund(redis: Any, *keys: str) -> None:
    """Give back counter slots when we couldn't actually issue a key. Best effort."""
    for key in keys:
        try:
            await redis.decr(key)
        except REDIS_ERRORS:
            logger.error(
                "sandbox_refund_failed", extra={"fields": {"event": "sandbox_refund_failed"}}
            )


@router.post("/v1/sandbox/keys")
async def create_sandbox_key(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    redis: Any = Depends(get_redis),
    registry: AgentRegistry | None = Depends(get_registry),
) -> dict[str, Any]:
    """Public, 1-click sandbox key: a throwaway agent capped at $0.50/day on gpt-4o-mini.

    Guard rails, in order: a per-client-IP limit (HTTP 429), then a global daily ceiling, so even
    a caller who forges their IP can't mint unlimited free spend. Every failure after a counter
    was bumped gives the slot back, so only real keys count against a visitor's quota.
    """
    reg = _require_registry(registry)
    peer = request.client.host if request.client else None
    forwarded = ",".join(request.headers.getlist("x-forwarded-for"))
    bucket = ip_bucket(client_ip(forwarded, peer, settings.trusted_proxy_hops))
    ip_key = f"sandbox:ip:{bucket}"
    global_key = f"sandbox:global:{datetime.now(timezone.utc):%Y-%m-%d}"
    limit = settings.sandbox_keys_per_ip_per_day

    unavailable = GatewayError(
        503, "Sandbox keys are temporarily unavailable", "service_unavailable_error", SANDBOX_UNAVAILABLE
    )
    try:
        ip_count, ip_ttl = await _bump_counter(redis, ip_key, _SANDBOX_WINDOW_SECONDS)
    except REDIS_ERRORS:
        raise unavailable  # fail closed: without the limiter this endpoint would be free money
    if ip_count > limit:
        # The blocked attempt stays counted; the window is fixed, so it expires with the rest.
        raise GatewayError(
            429,
            f"Sandbox key limit reached ({limit} per 24 hours per network). "
            "Request pilot onboarding to go further.",
            "rate_limit_error",
            SANDBOX_RATE_LIMITED,
            headers={"Retry-After": str(ip_ttl if ip_ttl > 0 else _SANDBOX_WINDOW_SECONDS)},
        )

    try:
        global_count, _ = await _bump_counter(redis, global_key, 2 * _SANDBOX_WINDOW_SECONDS)
    except REDIS_ERRORS:
        await _refund(redis, ip_key)
        raise unavailable
    if global_count > settings.sandbox_max_keys_per_day:
        await _refund(redis, ip_key, global_key)
        now = datetime.now(timezone.utc)
        seconds_to_midnight = 86400 - (now.hour * 3600 + now.minute * 60 + now.second)
        raise GatewayError(
            503,
            "Today's free sandbox keys are all taken. Please try again tomorrow, "
            "or request pilot onboarding.",
            "service_unavailable_error",
            SANDBOX_CAPACITY_REACHED,
            headers={"Retry-After": str(seconds_to_midnight)},
        )

    created = None
    try:
        for _ in range(_SANDBOX_ID_ATTEMPTS):  # 8 hex chars: a collision is ~1 in 4 billion
            try:
                created = await reg.create(
                    agent_id="sandbox-" + secrets.token_hex(4),
                    name=SANDBOX_AGENT_NAME,
                    daily_budget_usd=SANDBOX_DAILY_LIMIT_USD,
                    allowed_models=list(SANDBOX_MODELS),
                )
                break
            except AgentAlreadyExistsError:
                continue
    except SQLAlchemyError as exc:
        logger.error(
            "sandbox_registry_failed",
            extra={"fields": {"event": "sandbox_registry_failed", "error": type(exc).__name__}},
        )
        await _refund(redis, ip_key, global_key)
        raise GatewayError(
            503, "Agent registry is unavailable", "service_unavailable_error", REGISTRY_UNAVAILABLE
        )
    if created is None:
        await _refund(redis, ip_key, global_key)
        raise unavailable

    record, api_key = created
    logger.info(
        "sandbox_key_issued",
        extra={
            "fields": {
                "event": "sandbox_key_issued",
                "agent_id": record.agent_id,
                "ip_bucket": bucket[:8],  # enough to correlate abuse, not enough to identify anyone
            }
        },
    )
    response.headers["Cache-Control"] = "no-store"  # the body contains a secret
    return {
        "agent_id": record.agent_id,
        "api_key": api_key,
        "daily_limit_usd": SANDBOX_DAILY_LIMIT_USD,
    }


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