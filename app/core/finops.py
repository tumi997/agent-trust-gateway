"""Module 2: Redis-backed FinOps controls (loop circuit breaker + daily spend gatekeeper)."""

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings
from app.core.errors import (
    DAILY_BUDGET_EXCEEDED,
    FINOPS_UNAVAILABLE,
    LOOP_CIRCUIT_BREAKER_TRIGGERED,
    GatewayError,
)

logger = logging.getLogger("gateway.finops")

# Every Redis-side failure mode we want to handle uniformly.
REDIS_ERRORS = (RedisError, OSError, asyncio.TimeoutError)

# Daily spend keys are only meaningful for one UTC day; keep them 2 days for auditing.
SPEND_KEY_TTL_SECONDS = 2 * 24 * 60 * 60


def get_redis(request: Request) -> Redis:
    """FastAPI dependency: the shared Redis client created in the app lifespan."""
    return request.app.state.redis


# --------------------------------------------------------------------------- #
# Runaway loop circuit breaker
# --------------------------------------------------------------------------- #
def compute_loop_hash(agent_id: str, model: Any, messages: Any) -> str:
    """SHA-256 over (agent_id, model, messages). Messages are canonicalised so that
    key order / whitespace differences in the client's JSON don't evade detection."""
    messages_json = json.dumps(messages, sort_keys=True, separators=(",", ":"))
    material = "\x1f".join((agent_id, str(model), messages_json))  # unit separator avoids ambiguity
    return hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest()


async def check_loop_breaker(
    redis: Redis, agent_id: str, model: Any, messages: Any, settings: Settings
) -> None:
    """Count identical payloads in a fixed window; block once the count exceeds the limit."""
    key = f"loop:{compute_loop_hash(agent_id, model, messages)}"
    window = settings.loop_breaker_window_seconds

    # MULTI/EXEC: SET NX EX only creates the key (and its TTL) for the first hit in the
    # window; INCR then counts every hit. Atomic, so a key can never exist without a TTL.
    async with redis.pipeline(transaction=True) as pipe:
        pipe.set(key, 0, ex=window, nx=True)
        pipe.incr(key)
        pipe.ttl(key)
        _, count, ttl = await pipe.execute()

    if count > settings.loop_breaker_max_repeats:
        retry_after = ttl if isinstance(ttl, int) and ttl > 0 else window
        logger.warning(
            "loop_circuit_breaker_triggered",
            extra={
                "fields": {
                    "event": "loop_circuit_breaker_triggered",
                    "agent_id": agent_id,
                    "model": model if isinstance(model, str) else None,
                    "repeat_count": count,
                    "window_seconds": window,
                }
            },
        )
        raise GatewayError(
            429,
            f"Identical request sent {count} times within {window}s. "
            "Blocked by loop circuit breaker.",
            "rate_limit_error",
            LOOP_CIRCUIT_BREAKER_TRIGGERED,
            headers={"Retry-After": str(retry_after)},
        )


# --------------------------------------------------------------------------- #
# Daily spend gatekeeper
# --------------------------------------------------------------------------- #
def spend_key(agent_id: str, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return f"spend:{agent_id}:{now:%Y-%m-%d}"  # UTC day


async def get_daily_spend(redis: Redis, agent_id: str) -> float:
    raw = await redis.get(spend_key(agent_id))
    return float(raw) if raw is not None else 0.0


async def enforce_daily_budget(
    redis: Redis, agent_id: str, settings: Settings, budget_usd: float | None = None
) -> None:
    """`budget_usd` is the agent's own limit; without it the global default applies."""
    spent = await get_daily_spend(redis, agent_id)
    budget = settings.default_daily_budget_usd if budget_usd is None else budget_usd
    # >= so the budget is a hard cap: once it is fully consumed, nothing more goes out.
    if spent >= budget:
        logger.warning(
            "daily_budget_exceeded",
            extra={
                "fields": {
                    "event": "daily_budget_exceeded",
                    "agent_id": agent_id,
                    "spent_usd": round(spent, 6),
                    "budget_usd": budget,
                }
            },
        )
        raise GatewayError(
            402,
            f"Daily budget of ${budget:.2f} exhausted (spent ${spent:.4f}). Resets at 00:00 UTC.",
            "billing_error",
            DAILY_BUDGET_EXCEEDED,
        )


def _rates_for(model: str | None, settings: Settings) -> tuple[float, float, bool]:
    """(input_per_1k, output_per_1k, matched). Prefix match covers dated snapshots such as
    'gpt-4o-mini-2024-07-18'. 'gpt-4o-mini' must be tested before 'gpt-4o'."""
    name = (model or "").lower()
    if name.startswith("gpt-4o-mini"):
        return (
            settings.price_gpt_4o_mini_input_per_1k,
            settings.price_gpt_4o_mini_output_per_1k,
            True,
        )
    if name.startswith("gpt-4o"):
        return settings.price_gpt_4o_input_per_1k, settings.price_gpt_4o_output_per_1k, True
    # Unknown model: bill at gpt-4o rates rather than silently treating it as free.
    return settings.price_gpt_4o_input_per_1k, settings.price_gpt_4o_output_per_1k, False


def calculate_cost_usd(
    model: str | None, prompt_tokens: int, completion_tokens: int, settings: Settings
) -> float:
    input_rate, output_rate, matched = _rates_for(model, settings)
    if not matched:
        logger.warning(
            "unpriced_model_fallback",
            extra={"fields": {"event": "unpriced_model_fallback", "model": model}},
        )
    cost = (prompt_tokens / 1000) * input_rate + (completion_tokens / 1000) * output_rate
    return round(cost, 8)


async def record_spend(redis: Redis, agent_id: str, cost_usd: float) -> float:
    """Atomically add cost to today's counter and (re)set its expiry. Returns the new total."""
    key = spend_key(agent_id)
    async with redis.pipeline(transaction=True) as pipe:
        pipe.incrbyfloat(key, cost_usd)
        pipe.expire(key, SPEND_KEY_TTL_SECONDS)
        total, _ = await pipe.execute()
    return float(total)


def _as_int(value: Any) -> int:
    try:
        return max(int(value), 0)
    except (TypeError, ValueError):
        return 0


async def record_usage_cost(
    redis: Redis, agent_id: str, model: str | None, usage: dict[str, Any], settings: Settings
) -> float:
    """Price a completed response and add it to the agent's daily spend.

    Never raises on Redis errors: the upstream call already happened and the client
    must still receive its response. A failed write is logged loudly instead.
    """
    cost = calculate_cost_usd(
        model,
        _as_int(usage.get("prompt_tokens")),
        _as_int(usage.get("completion_tokens")),
        settings,
    )
    if cost <= 0:
        return cost
    try:
        await record_spend(redis, agent_id, cost)
    except REDIS_ERRORS as exc:
        logger.error(
            "spend_record_failed",
            extra={
                "fields": {
                    "event": "spend_record_failed",
                    "agent_id": agent_id,
                    "cost_usd": cost,
                    "error": type(exc).__name__,
                }
            },
        )
    return cost


# --------------------------------------------------------------------------- #
# Pre-flight entry point used by the proxy
# --------------------------------------------------------------------------- #
async def run_preflight_checks(
    redis: Redis,
    agent_id: str,
    model: Any,
    messages: Any,
    settings: Settings,
    daily_budget_usd: float | None = None,
) -> None:
    """Loop breaker, then daily budget (the agent's own, else the global default).
    Raises GatewayError(429 / 402) to block the request.

    Redis outages follow `settings.redis_fail_open`: closed (503) by default.
    """
    try:
        await check_loop_breaker(redis, agent_id, model, messages, settings)
        await enforce_daily_budget(redis, agent_id, settings, daily_budget_usd)
    except REDIS_ERRORS as exc:
        logger.error(
            "finops_redis_error",
            extra={
                "fields": {
                    "event": "finops_redis_error",
                    "agent_id": agent_id,
                    "error": type(exc).__name__,
                    "fail_open": settings.redis_fail_open,
                }
            },
        )
        if settings.redis_fail_open:
            return
        raise GatewayError(
            503,
            "FinOps controls are temporarily unavailable",
            "service_unavailable_error",
            FINOPS_UNAVAILABLE,
        ) from exc
_RESERVE_LOCK = asyncio.Lock()

def estimate_reservation_usd(model: str | None, payload: dict[str, Any], settings: Settings, budget_usd: float) -> float:
    msgs = payload.get("messages")
    p_tok = max((len(json.dumps(msgs, default=str)) if msgs is not None else 0) // 4, 1)
    raw_max = payload.get("max_completion_tokens") or payload.get("max_tokens")
    try:
        c_tok = max(int(raw_max), 1) if raw_max is not None else 256
    except (TypeError, ValueError):
        c_tok = 256
    est = calculate_cost_usd(model, p_tok, c_tok, settings)
    if raw_max is None and budget_usd > 0 and est > budget_usd * 0.5:
        est = round(budget_usd * 0.5, 8)
    return max(est, 0.0)

async def reserve_budget(redis: Redis, agent_id: str, model: str | None, payload: dict[str, Any], settings: Settings, daily_budget_usd: float | None = None) -> float:
    budget = settings.default_daily_budget_usd if daily_budget_usd is None else daily_budget_usd
    reserve_usd = estimate_reservation_usd(model, payload, settings, budget)
    try:
        async with _RESERVE_LOCK:
            spent = await get_daily_spend(redis, agent_id)
            if spent >= budget or round(spent + reserve_usd, 8) > round(budget, 8):
                raise GatewayError(402, f"Daily budget of ${budget:.2f} exhausted (spent ${spent:.4f}). Resets at 00:00 UTC.", "billing_error", DAILY_BUDGET_EXCEEDED)
            if reserve_usd > 0:
                await record_spend(redis, agent_id, reserve_usd)
            return reserve_usd
    except GatewayError:
        raise
    except REDIS_ERRORS as exc:
        if settings.redis_fail_open:
            return 0.0
        raise GatewayError(503, "FinOps controls are temporarily unavailable", "service_unavailable_error", FINOPS_UNAVAILABLE) from exc

async def settle_reservation(redis: Redis, agent_id: str, reserved_usd: float, actual_cost_usd: float = 0.0) -> None:
    delta = round(actual_cost_usd - reserved_usd, 8)
    if delta == 0:
        return
    try:
        tot = await record_spend(redis, agent_id, delta)
        if tot < 0:
            await record_spend(redis, agent_id, abs(tot))
    except REDIS_ERRORS:
        pass
