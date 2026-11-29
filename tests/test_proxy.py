import os

import fakeredis.aioredis
import httpx
import pytest
import pytest_asyncio

# Set before importing create_app: Settings requires OPENAI_API_KEY at startup.
os.environ.setdefault("OPENAI_API_KEY", "sk-test-not-a-real-key")

from app.core.audit import AuditLedger, get_ledger
from app.core.config import get_settings
from app.core.finops import get_redis, spend_key
from app.main import create_app


@pytest_asyncio.fixture
async def gateway(tmp_path):
    """FastAPI + isolated Redis/SQLite + mocked upstream; no live services/network."""
    get_settings.cache_clear()
    settings = get_settings()
    # Make credential/model policy deterministic even if the developer shell has env overrides.
    settings.agent_keys_json = {
        "agent-test-001": "sk-agent-secret-001",
        "loop-agent-001": "sk-agent-secret-001",
        "budget-agent-001": "sk-agent-secret-001",
    }
    settings.allowed_models = ["gpt-4o", "gpt-4o-mini"]
    app = create_app()

    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    ledger = AuditLedger(f"sqlite+aiosqlite:///{tmp_path / 'proxy-audit.db'}")
    await ledger.init()
    app.state.audit_ledger = ledger
    upstream_requests = []
    upstream_actions = []

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        upstream_requests.append(request)
        if not upstream_actions:
            return httpx.Response(
                200,
                json={"id": "chatcmpl-test", "choices": [], "model": "gpt-4o"},
            )
        action = upstream_actions.pop(0)
        if isinstance(action, BaseException):
            raise action
        return action

    app.state.redis = redis
    app.state.http_client = httpx.AsyncClient(
        base_url=settings.openai_base_url.rstrip("/") + "/",
        transport=httpx.MockTransport(upstream_handler),
        timeout=10.0,
    )
    app.dependency_overrides[get_redis] = lambda: redis
    app.dependency_overrides[get_ledger] = lambda: ledger

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        yield client, redis, upstream_actions, upstream_requests, settings

    app.dependency_overrides.clear()
    await app.state.http_client.aclose()
    await redis.aclose()
    await ledger.close()
    get_settings.cache_clear()


def valid_payload(message="Hello"):
    return {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": message}],
    }


def agent_headers(agent_id="agent-test-001"):
    return {"X-Agent-ID": agent_id, "X-Agent-Key": "sk-agent-secret-001"}


@pytest.mark.asyncio
async def test_missing_agent_id_returns_401(gateway):
    client, _, _, upstream_requests, _ = gateway
    response = await client.post(
        "/v1/chat/completions", json=valid_payload()
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "missing_agent_id"
    assert upstream_requests == []


@pytest.mark.asyncio
async def test_valid_request_is_forwarded_and_upstream_response_returned(gateway):
    client, _, actions, upstream_requests, _ = gateway
    expected = {
        "id": "chatcmpl-mocked",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Mocked"}}],
    }
    actions.append(httpx.Response(200, json=expected))
    response = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload(),
    )
    assert response.status_code == 200
    assert response.json() == expected
    assert len(upstream_requests) == 1
    upstream = upstream_requests[0]
    assert upstream.method == "POST"
    assert upstream.url.path.endswith("/v1/chat/completions")
    assert upstream.headers["Authorization"] == "Bearer sk-test-not-a-real-key"


@pytest.mark.asyncio
async def test_upstream_timeout_returns_504(gateway):
    client, _, actions, upstream_requests, _ = gateway
    actions.append(httpx.ReadTimeout("simulated upstream read timeout"))
    response = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload(),
    )
    assert response.status_code == 504
    assert response.json()["error"]["code"] == "upstream_timeout"
    assert len(upstream_requests) == 1


@pytest.mark.asyncio
async def test_upstream_500_is_passed_through_and_gateway_stays_alive(gateway):
    client, _, actions, upstream_requests, _ = gateway
    upstream_error = {
        "error": {"message": "upstream failure", "type": "server_error"}
    }
    actions.append(httpx.Response(500, json=upstream_error))
    response = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload(),
    )
    assert response.status_code == 500
    assert response.json() == upstream_error
    assert len(upstream_requests) == 1

    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_six_identical_requests_trigger_loop_breaker_on_sixth(gateway):
    client, _, _, upstream_requests, settings = gateway
    payload = valid_payload("repeat this exact payload")
    statuses = []

    for _ in range(6):
        response = await client.post(
            "/v1/chat/completions",
            headers=agent_headers("loop-agent-001"),
            json=payload,
        )
        statuses.append(response.status_code)
        if response.status_code == 429:
            assert response.json()["error"]["code"] == (
                "LOOP_CIRCUIT_BREAKER_TRIGGERED"
            )
            assert "Retry-After" in response.headers

    assert statuses == [200, 200, 200, 200, 200, 429]
    assert len(upstream_requests) == 5
    assert settings.loop_breaker_max_repeats == 5
    assert settings.loop_breaker_window_seconds == 30


@pytest.mark.asyncio
async def test_daily_budget_exhaustion_blocks_next_request(gateway):
    client, redis, _, upstream_requests, settings = gateway
    agent_id = "budget-agent-001"
    await redis.set(
        spend_key(agent_id),
        str(settings.default_daily_budget_usd + 0.01),
    )

    response = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(agent_id),
        json=valid_payload("a unique budget test request"),
    )

    assert response.status_code == 402
    assert response.json()["error"]["code"] == "DAILY_BUDGET_EXCEEDED"
    assert upstream_requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("agent_id", ["../admin", "bad agent", "ab", "name\ninjected"])
async def test_invalid_agent_id_returns_400(gateway, agent_id):
    client, _, _, upstream_requests, _ = gateway
    response = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(agent_id),
        json=valid_payload(),
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_AGENT_ID"
    assert upstream_requests == []


@pytest.mark.asyncio
async def test_payload_over_5_mib_returns_413(gateway):
    client, _, _, upstream_requests, settings = gateway
    oversized = b'{"model":"gpt-4o","messages":[],"padding":"' + (
        b"x" * (settings.max_request_body_bytes + 1)
    ) + b'"}'

    response = await client.post(
        "/v1/chat/completions",
        headers={
            **agent_headers(),
            "Content-Type": "application/json",
        },
        content=oversized,
    )

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert upstream_requests == []
