import asyncio
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator

import httpx
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response, StreamingResponse
from redis.asyncio import Redis
from sqlalchemy.exc import SQLAlchemyError

from app.core.audit import ACTION_ALLOWED, ACTION_BLOCKED, REASON_OK, AuditLedger, get_ledger
from app.core.config import Settings, get_settings
from app.core.errors import (
    AUDIT_UNAVAILABLE,
    INVALID_AGENT_ID,
    INVALID_JSON,
    MISSING_AGENT_ID,
    PAYLOAD_TOO_LARGE,
    UPSTREAM_TIMEOUT,
    UPSTREAM_UNREACHABLE,
    GatewayError,
)
from app.core.finops import calculate_cost_usd, get_redis, reserve_budget, run_preflight_checks, settle_reservation
from app.core.registry import AgentRegistry, get_registry
from app.core.trust import (
    authenticate_admin,
    enforce_model_policy,
    enforce_pii_policy,
    resolve_agent,
)

logger = logging.getLogger("gateway.proxy")
router = APIRouter(prefix="/v1", tags=["proxy"])

# Bodies larger than this are PII-scanned in a worker thread: a 5 MB scan takes ~0.5 s of CPU
# and would otherwise stall the event loop for every other agent.
_SCAN_OFFLOAD_BYTES = 256 * 1024

AGENT_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{3,64}$")

# Hop-by-hop / framing headers that must not be copied from the upstream response.
_EXCLUDED_RESPONSE_HEADERS = {
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
}


def validate_agent_id(raw: str | None) -> str:
    """401 if the header is absent/empty, 400 if it is not a well-formed agent ID."""
    agent_id = raw.strip() if raw else ""
    if not agent_id:
        raise GatewayError(
            401, "Missing required header: X-Agent-ID", "authentication_error", MISSING_AGENT_ID
        )
    # fullmatch: `$` alone would tolerate a trailing newline.
    if not AGENT_ID_PATTERN.fullmatch(agent_id):
        raise GatewayError(
            400,
            "Invalid X-Agent-ID: must match ^[a-zA-Z0-9_-]{3,64}$",
            "invalid_request_error",
            INVALID_AGENT_ID,
        )
    return agent_id


async def _read_body_limited(request: Request, limit: int) -> bytes:
    """Read the request body, aborting with 413 as soon as it exceeds `limit` bytes."""

    def too_large() -> GatewayError:
        return GatewayError(
            413,
            f"Request body exceeds the {limit // (1024 * 1024)} MB limit",
            "invalid_request_error",
            PAYLOAD_TOO_LARGE,
        )

    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise too_large()  # reject without reading a single byte
        except ValueError:
            pass  # malformed header: fall through to the streaming count below

    chunks: list[bytes] = []
    size = 0
    # Count actual bytes too: chunked uploads carry no Content-Length, and it can lie.
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise too_large()
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_json_object(raw_body: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(raw_body)
        if not isinstance(payload, dict):
            raise ValueError("body is not a JSON object")
    except (ValueError, RecursionError):  # RecursionError: pathologically nested JSON
        raise GatewayError(
            400, "Request body must be a valid JSON object", "invalid_request_error", INVALID_JSON
        )
    return payload


def _filter_headers(headers: httpx.Headers) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _EXCLUDED_RESPONSE_HEADERS}


def _usage_from_body(body: bytes) -> dict[str, Any] | None:
    try:
        data = json.loads(body)
    except ValueError:
        return None
    usage = data.get("usage") if isinstance(data, dict) else None
    return usage if isinstance(usage, dict) else None


def _usage_from_sse_line(line: bytes) -> dict[str, Any] | None:
    line = line.strip()
    if not line.startswith(b"data:"):
        return None
    data = line[5:].strip()
    if not data or data == b"[DONE]":
        return None
    return _usage_from_body(data)


def _log_request(
    *,
    request_id: str,
    agent_id: str,
    timestamp: datetime,
    model: str | None,
    stream: bool,
    status_code: int,
    started: float,
    usage: dict[str, Any] | None = None,
    cost_usd: float | None = None,
    error: str | None = None,
) -> None:
    usage = usage or {}
    fields: dict[str, Any] = {
        "event": "llm_proxy_request",
        "request_id": request_id,
        "agent_id": agent_id,
        "timestamp": timestamp.isoformat(),
        "model": model,
        "stream": stream,
        "status_code": status_code,
        "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "total_tokens": usage.get("total_tokens"),
        "cost_usd": cost_usd,
    }
    if error:
        fields["error"] = error
    logger.info("llm_proxy_request", extra={"fields": fields})


@router.post("/chat/completions")
async def chat_completions(
    request: Request,
    settings: Settings = Depends(get_settings),
    redis: Redis = Depends(get_redis),
    ledger: AuditLedger = Depends(get_ledger),
    registry: AgentRegistry | None = Depends(get_registry),
):
    request_id = uuid.uuid4().hex
    received_at = datetime.now(timezone.utc)
    started = time.perf_counter()

    agent_id = "unknown"  # becomes the claimed ID as soon as it is well-formed
    model: str | None = None
    is_stream = False
    reserved_usd = 0.0
    settled = False

    async def audit(action: str, reason_code: str, cost_usd: float = 0.0) -> None:
        # Reads agent_id / model at call time, so it records the latest known values.
        await ledger.record_best_effort(
            request_id=request_id,
            timestamp=received_at,
            agent_id=agent_id,
            model=model,
            action=action,
            reason_code=reason_code,
            cost_usd=cost_usd,
        )

    # --- Gate: identity, size, JSON, policy firewall, FinOps. Nothing leaves the gateway yet. ---
    try:
        agent_id = validate_agent_id(request.headers.get("x-agent-id"))
        # Registry first (revocation, per-agent key/models/budget), .env mapping as the fallback.
        agent = await resolve_agent(agent_id, request.headers.get("x-agent-key"), settings, registry)

        raw_body = await _read_body_limited(request, settings.max_request_body_bytes)
        payload = _parse_json_object(raw_body)
        raw_model = payload.get("model")
        model = raw_model[:128] if isinstance(raw_model, str) else None
        is_stream = bool(payload.get("stream"))

        enforce_model_policy(agent_id, raw_model, settings, agent.allowed_models)
        if len(raw_body) > _SCAN_OFFLOAD_BYTES:
            await asyncio.to_thread(enforce_pii_policy, agent_id, payload.get("messages"))
        else:
            enforce_pii_policy(agent_id, payload.get("messages"))
        await run_preflight_checks(
            redis,
            agent_id,
            raw_model,
            payload.get("messages"),
            settings,
            daily_budget_usd=agent.daily_budget_usd,
        )
        reserved_usd = await reserve_budget(redis, agent_id, raw_model, payload, settings, daily_budget_usd=agent.daily_budget_usd)
    except GatewayError as exc:
        _log_request(
            request_id=request_id,
            agent_id=agent_id,
            timestamp=received_at,
            model=model,
            stream=is_stream,
            status_code=exc.status_code,
            started=started,
            error=exc.code,
        )
        await audit(ACTION_BLOCKED, exc.code or "BLOCKED")
        raise

    log_ctx = dict(
        request_id=request_id,
        agent_id=agent_id,
        timestamp=received_at,
        model=model,
        stream=is_stream,
        started=started,
    )

    client: httpx.AsyncClient = request.app.state.http_client
    upstream_request = client.build_request(
        "POST",
        "chat/completions",
        content=raw_body,  # forward the client's bytes untouched
        headers={
            "Authorization": f"Bearer {settings.openai_api_key.get_secret_value()}",
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",  # keep the byte stream exact, no decompression needed
        },
    )

    # The gateway allowed this request; from here on the audit row records the outcome.
    # Always send with stream=True so we control exactly when the body is read and closed.
    try:
        upstream = await client.send(upstream_request, stream=True)
    except httpx.TimeoutException:
        if reserved_usd > 0 and not settled:
            await asyncio.shield(settle_reservation(redis, agent_id, reserved_usd, 0.0))
            settled = True
        _log_request(**log_ctx, status_code=504, error=UPSTREAM_TIMEOUT)
        await audit(ACTION_ALLOWED, UPSTREAM_TIMEOUT.upper())
        raise GatewayError(504, "Upstream request timed out", "upstream_error", UPSTREAM_TIMEOUT)
    except httpx.RequestError as exc:
        if reserved_usd > 0 and not settled:
            await asyncio.shield(settle_reservation(redis, agent_id, reserved_usd, 0.0))
            settled = True
        _log_request(**log_ctx, status_code=502, error=f"{UPSTREAM_UNREACHABLE}: {type(exc).__name__}")
        await audit(ACTION_ALLOWED, UPSTREAM_UNREACHABLE.upper())
        raise GatewayError(
            502, "Could not reach upstream provider", "upstream_error", UPSTREAM_UNREACHABLE
        )

    # --- Streaming success: relay bytes as they arrive; `relay` owns closing the upstream. ---
    if is_stream and upstream.status_code < 400:
        max_buffer = settings.max_sse_buffer_bytes

        async def relay() -> AsyncIterator[bytes]:
            usage: dict[str, Any] | None = None
            buffer = b""
            parsing = True  # flips to False if the line buffer overflows
            error: str | None = None

            async def finalize() -> None:
                await upstream.aclose()
                stream_cost = 0.0
                if not error and usage:
                    stream_cost = calculate_cost_usd(
                        model,
                        max(int(usage.get("prompt_tokens") or 0), 0),
                        max(int(usage.get("completion_tokens") or 0), 0),
                        settings,
                    )
                if reserved_usd > 0:
                    await settle_reservation(redis, agent_id, reserved_usd, stream_cost)
                _log_request(
                    **log_ctx,
                    status_code=upstream.status_code,
                    usage=usage,
                    cost_usd=stream_cost if usage else None,
                    error=error,
                )
                await audit(
                    ACTION_ALLOWED,
                    "UPSTREAM_STREAM_ERROR" if error else REASON_OK,
                    stream_cost,
                )

            try:
                async for chunk in upstream.aiter_raw():
                    yield chunk
                    if not parsing:
                        continue
                    buffer += chunk
                    *lines, buffer = buffer.split(b"\n")
                    for line in lines:
                        usage = _usage_from_sse_line(line) or usage
                    if len(buffer) > max_buffer:
                        # A "line" this long is not a valid SSE event. Stop parsing (usage
                        # logging is best-effort) but keep relaying so the client is unaffected.
                        parsing = False
                        buffer = b""
                        logger.warning(
                            "sse_buffer_overflow",
                            extra={
                                "fields": {
                                    "event": "sse_buffer_overflow",
                                    "request_id": request_id,
                                    "agent_id": agent_id,
                                    "limit_bytes": max_buffer,
                                }
                            },
                        )
            except httpx.HTTPError as exc:
                error = f"upstream_stream_error: {type(exc).__name__}"
                raise
            finally:
                # Shielded: a client disconnect cancels this task, and the audit row must
                # still be written.
                await asyncio.shield(finalize())

        return StreamingResponse(
            relay(),
            status_code=upstream.status_code,
            headers=_filter_headers(upstream.headers),
        )

    # --- Buffered path: non-streaming requests, and upstream errors on streaming ones. ---
    try:
        try:
            body = await upstream.aread()
        except httpx.TimeoutException:
            _log_request(**log_ctx, status_code=504, error=UPSTREAM_TIMEOUT)
            await audit(ACTION_ALLOWED, UPSTREAM_TIMEOUT.upper())
            raise GatewayError(
                504, "Upstream request timed out", "upstream_error", UPSTREAM_TIMEOUT
            )
        except httpx.RequestError as exc:
            _log_request(
                **log_ctx, status_code=502, error=f"{UPSTREAM_UNREACHABLE}: {type(exc).__name__}"
            )
            await audit(ACTION_ALLOWED, UPSTREAM_UNREACHABLE.upper())
            raise GatewayError(
                502, "Could not reach upstream provider", "upstream_error", UPSTREAM_UNREACHABLE
            )

        usage = _usage_from_body(body)
        cost_usd: float | None = None
        if not is_stream and upstream.status_code < 400 and usage:
            cost_usd = calculate_cost_usd(model, max(int(usage.get('prompt_tokens') or 0), 0), max(int(usage.get('completion_tokens') or 0), 0), settings)
            await settle_reservation(redis, agent_id, reserved_usd, cost_usd)
            settled = True

        _log_request(**log_ctx, status_code=upstream.status_code, usage=usage, cost_usd=cost_usd)
        await audit(
            ACTION_ALLOWED,
            REASON_OK if upstream.status_code < 400 else f"UPSTREAM_HTTP_{upstream.status_code}",
            cost_usd or 0.0,
        )
        return Response(
            content=body,
            status_code=upstream.status_code,
            headers=_filter_headers(upstream.headers),
        )
    finally:
        if reserved_usd > 0 and not settled:
            await asyncio.shield(settle_reservation(redis, agent_id, reserved_usd, 0.0))
        await upstream.aclose()  # connection is released on every path, including errors


@router.get("/audit/verify", tags=["audit"])
async def verify_audit_ledger(
    request: Request,
    settings: Settings = Depends(get_settings),
    ledger: AuditLedger = Depends(get_ledger),
) -> dict[str, Any]:
    """Admin-only: re-hash the whole ledger and report the first sign of tampering, if any."""
    authenticate_admin(request.headers.get("x-admin-key"), settings)
    try:
        return await ledger.verify_chain()
    except SQLAlchemyError as exc:
        logger.error(
            "audit_verify_failed",
            extra={"fields": {"event": "audit_verify_failed", "error": type(exc).__name__}},
        )
        raise GatewayError(
            503, "Audit ledger is unavailable", "service_unavailable_error", AUDIT_UNAVAILABLE
        )