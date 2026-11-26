"""TrustedAgentClient: a zero-bloat, drop-in wrapper for talking to the Agent Trust & FinOps Gateway.

It does three things: injects the agent's identity headers, points at the gateway, and turns the
gateway's blocking decisions into typed exceptions. It never retries: a blocked request is a
verdict, and re-sending a request the loop breaker just refused only extends the block.
"""

from __future__ import annotations

import json
from typing import Any, Mapping, Optional

import httpx

SDK_VERSION = "0.1.0"
DEFAULT_TIMEOUT = 120.0  # matches the gateway's default upstream timeout


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #
class AgentTrustError(Exception):
    """Base class for every error this SDK raises on purpose."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        code: Optional[str] = None,
        error_type: Optional[str] = None,
        body: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code  # e.g. "PII_POLICY_VIOLATION"
        self.error_type = error_type
        self.body = body  # the parsed JSON error body, if there was one

    def __str__(self) -> str:
        label = self.code or "ERROR"
        http = f" (HTTP {self.status_code})" if self.status_code else ""
        return f"{label}{http}: {self.message}"


class AuthenticationError(AgentTrustError):
    """401: the agent ID / key pair was missing, unknown or wrong."""


class PolicyViolationError(AgentTrustError):
    """403: blocked by policy. `.code` is PII_POLICY_VIOLATION or MODEL_NOT_ALLOWED."""


class BudgetExceededError(AgentTrustError):
    """402: the agent has spent its daily budget (resets at 00:00 UTC)."""


class LoopBreakerError(AgentTrustError):
    """429: the same request was repeated too often, the runaway-loop circuit breaker fired."""

    def __init__(self, message: str, *, retry_after: Optional[float] = None, **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self.retry_after = retry_after  # seconds until the window resets, when the gateway says


class APIStatusError(AgentTrustError):
    """Any other non-2xx response: malformed request, oversize body, or an error passed through
    from the upstream provider."""


class GatewayConnectionError(AgentTrustError):
    """The gateway could not be reached, or did not answer in time."""


_CODE_TO_EXCEPTION = {
    "LOOP_CIRCUIT_BREAKER_TRIGGERED": LoopBreakerError,
    "DAILY_BUDGET_EXCEEDED": BudgetExceededError,
    "PII_POLICY_VIOLATION": PolicyViolationError,
    "MODEL_NOT_ALLOWED": PolicyViolationError,
    "INVALID_AGENT_CREDENTIALS": AuthenticationError,
    "missing_agent_id": AuthenticationError,
}


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None  # an HTTP-date; the gateway only sends seconds


def error_from_response(status_code: int, headers: Mapping[str, str], text: str) -> AgentTrustError:
    """Map a non-2xx gateway response onto the matching exception type."""
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, dict):
        message = str(err.get("message") or "Request failed")
        code = str(err["code"]) if err.get("code") is not None else None
        error_type = err.get("type")
    else:
        message = text.strip()[:200] or f"HTTP {status_code}"
        code = error_type = None

    exc_class = _CODE_TO_EXCEPTION.get(code, APIStatusError) if code else APIStatusError
    kwargs: dict[str, Any] = dict(status_code=status_code, code=code, error_type=error_type, body=body)
    if exc_class is LoopBreakerError:
        kwargs["retry_after"] = _parse_retry_after(headers.get("retry-after"))
    return exc_class(message, **kwargs)


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
def _normalise_base_url(base_url: str) -> str:
    url = base_url.strip().rstrip("/")
    return url[: -len("/v1")] if url.endswith("/v1") else url  # accept both ".../" and ".../v1"


class TrustedAgentClient:
    """Calls the gateway's OpenAI-compatible /v1/chat/completions on behalf of one agent.

        client = TrustedAgentClient("https://gateway.example.com", "billing-bot", "sk-agent-...")
        reply = client.chat_completions("gpt-4o-mini", [{"role": "user", "content": "hi"}])
        print(reply["choices"][0]["message"]["content"])

    Streaming (`stream=True`) is not supported in this version.
    """

    def __init__(
        self,
        base_url: str,
        agent_id: str,
        agent_key: str,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        if not base_url or not agent_id or not agent_key:
            raise ValueError("base_url, agent_id and agent_key are all required")
        self.base_url = _normalise_base_url(base_url)
        self.agent_id = agent_id
        self._client = httpx.Client(
            base_url=self.base_url,
            headers={
                "X-Agent-ID": agent_id,
                "X-Agent-Key": agent_key,
                "User-Agent": f"agent-trust-sdk/{SDK_VERSION}",
            },
            timeout=timeout,
            transport=transport,
        )

    def chat_completions(
        self, model: str, messages: list[dict[str, Any]], **kwargs: Any
    ) -> dict[str, Any]:
        """Send a chat completion through the gateway and return the parsed OpenAI response.

        Extra keyword arguments (temperature, max_tokens, tools, ...) go into the request body.

        Raises:
            AuthenticationError, PolicyViolationError, BudgetExceededError, LoopBreakerError:
                the gateway refused the request.
            APIStatusError: any other non-2xx response.
            GatewayConnectionError: network failure or timeout.
        """
        if kwargs.get("stream"):
            raise ValueError("stream=True is not supported by this SDK version")
        payload = {"model": model, "messages": messages, **kwargs}
        try:
            response = self._client.post("/v1/chat/completions", json=payload)
        except httpx.TimeoutException as exc:
            raise GatewayConnectionError(f"Gateway request to {self.base_url} timed out") from exc
        except httpx.RequestError as exc:
            raise GatewayConnectionError(
                f"Could not reach the gateway at {self.base_url} ({type(exc).__name__})"
            ) from exc

        if response.status_code >= 400:
            raise error_from_response(response.status_code, response.headers, response.text)
        try:
            return response.json()
        except ValueError as exc:
            raise APIStatusError(
                "Gateway returned a non-JSON success response", status_code=response.status_code
            ) from exc

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "TrustedAgentClient":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def __repr__(self) -> str:  # never include the key
        return f"TrustedAgentClient(base_url={self.base_url!r}, agent_id={self.agent_id!r})"