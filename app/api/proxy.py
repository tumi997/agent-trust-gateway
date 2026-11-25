import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator

import httpx
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import Response, StreamingResponse
from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.errors import (
    INVALID_AGENT_ID,
    INVALID_JSON,
    MISSING_AGENT_ID,
    PAYLOAD_TOO_LARGE,
    UPSTREAM_TIMEOUT,
    UPSTREAM_UNREACHABLE,
    GatewayError,
)
from app.core.finops import get_redis, record_usage_cost, run_preflight_checks

logger = logging.getLogger("gateway.proxy")
router = APIRouter(prefix="/v1", tags=["proxy"])

AGENT_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{3,64}$")

# Hop-by-hop / framing headers that must not be copied from the upstream response.
_EXCLUDED_RESPONSE_HEADERS = {
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
}


async def require_agent_id(
    x_agent_id: str | None = Header(default=None, alias="X-Agent-ID"),
) -> str:
    """401 if the header is absent/empty, 400 if it is not a well-formed agent ID.
    Runs before the body is read."""
    agent_id = x_agent_id.strip() if x_agent_id else ""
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
    except ValueError:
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
    agent_id: str = Depends(require_agent_id),
    settings: Settings = Depends(get_settings),
    redis: Redis = Depends(get_redis),
):
    request_id = uuid.uuid4().hex
    received_at = datetime.now(timezone.utc)
    started = time.perf_counter()

    model: str | None = None
    is_stream = False

    # --- Pre-flight: size limit, JSON, loop breaker, daily budget. Nothing leaves the gateway yet. ---
    try:
        raw_body = await _read_body_limited(request, settings.max_request_body_bytes)
        payload = _parse_json_object(raw_body)
        raw_model = payload.get("model")
        model = raw_model if isinstance(raw_model, str) else None
        is_stream = bool(payload.get("stream"))
        await run_preflight_checks(redis, agent_id, raw_model, payload.get("messages"), settings)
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

    # Always send with stream=True so we control exactly when the body is read and closed.
    try:
        upstream = await client.send(upstream_request, stream=True)
    except httpx.TimeoutException:
        _log_request(**log_ctx, status_code=504, error=UPSTREAM_TIMEOUT)
        raise GatewayError(504, "Upstream request timed out", "upstream_error", UPSTREAM_TIMEOUT)
    except httpx.RequestError as exc:
        _log_request(**log_ctx, status_code=502, error=f"{UPSTREAM_UNREACHABLE}: {type(exc).__name__}")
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
                await upstream.aclose()
                _log_request(
                    **log_ctx, status_code=upstream.status_code, usage=usage, error=error
                )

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
            raise GatewayError(
                504, "Upstream request timed out", "upstream_error", UPSTREAM_TIMEOUT
            )
        except httpx.RequestError as exc:
            _log_request(
                **log_ctx, status_code=502, error=f"{UPSTREAM_UNREACHABLE}: {type(exc).__name__}"
            )
            raise GatewayError(
                502, "Could not reach upstream provider", "upstream_error", UPSTREAM_UNREACHABLE
            )

        usage = _usage_from_body(body)
        cost_usd: float | None = None
        if not is_stream and upstream.status_code < 400 and usage:
            cost_usd = await record_usage_cost(redis, agent_id, model, usage, settings)

        _log_request(**log_ctx, status_code=upstream.status_code, usage=usage, cost_usd=cost_usd)
        return Response(
            content=body,
            status_code=upstream.status_code,
            headers=_filter_headers(upstream.headers),
        )
    finally:
        await upstream.aclose()  # connection is released on every path, including errors