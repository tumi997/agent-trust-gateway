import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator

import httpx
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import Response, StreamingResponse

from app.core.config import Settings, get_settings
from app.core.errors import GatewayError

logger = logging.getLogger("gateway.proxy")
router = APIRouter(prefix="/v1", tags=["proxy"])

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
    """Reject any request without a non-empty X-Agent-ID header (runs before body parsing)."""
    if not x_agent_id or not x_agent_id.strip():
        raise GatewayError(
            401, "Missing required header: X-Agent-ID", "authentication_error", "missing_agent_id"
        )
    return x_agent_id.strip()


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
    }
    if error:
        fields["error"] = error
    logger.info("llm_proxy_request", extra={"fields": fields})


@router.post("/chat/completions")
async def chat_completions(
    request: Request,
    agent_id: str = Depends(require_agent_id),
    settings: Settings = Depends(get_settings),
):
    request_id = uuid.uuid4().hex
    received_at = datetime.now(timezone.utc)
    started = time.perf_counter()

    raw_body = await request.body()
    try:
        payload = json.loads(raw_body)
        if not isinstance(payload, dict):
            raise ValueError("body is not a JSON object")
    except ValueError:
        raise GatewayError(
            400, "Request body must be a valid JSON object", "invalid_request_error", "invalid_json"
        )

    model = payload.get("model")
    is_stream = bool(payload.get("stream"))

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

    try:
        upstream = await client.send(upstream_request, stream=is_stream)
    except httpx.TimeoutException:
        _log_request(**log_ctx, status_code=504, error="upstream_timeout")
        raise GatewayError(504, "Upstream request timed out", "upstream_error", "upstream_timeout")
    except httpx.RequestError as exc:
        _log_request(**log_ctx, status_code=502, error=f"upstream_unreachable: {type(exc).__name__}")
        raise GatewayError(502, "Could not reach upstream provider", "upstream_error", "upstream_unreachable")

    # --- Non-streaming: buffer, log usage, return the upstream response as-is ---
    if not is_stream:
        _log_request(
            **log_ctx, status_code=upstream.status_code, usage=_usage_from_body(upstream.content)
        )
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=_filter_headers(upstream.headers),
        )

    # --- Streaming: upstream errors arrive as plain JSON, not SSE ---
    if upstream.status_code >= 400:
        body = await upstream.aread()
        await upstream.aclose()
        _log_request(**log_ctx, status_code=upstream.status_code, usage=_usage_from_body(body))
        return Response(
            content=body,
            status_code=upstream.status_code,
            headers=_filter_headers(upstream.headers),
        )

    async def relay() -> AsyncIterator[bytes]:
        usage: dict[str, Any] | None = None
        buffer = b""
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
                buffer += chunk
                *lines, buffer = buffer.split(b"\n")
                for line in lines:
                    usage = _usage_from_sse_line(line) or usage
        finally:
            await upstream.aclose()
            _log_request(**log_ctx, status_code=upstream.status_code, usage=usage)

    return StreamingResponse(
        relay(),
        status_code=upstream.status_code,
        headers=_filter_headers(upstream.headers),
    )