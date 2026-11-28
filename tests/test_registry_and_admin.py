import hashlib
import json
from datetime import datetime, timezone
from typing import Any

import fakeredis.aioredis
import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from pydantic import SecretStr

from app.core.config import get_settings
from app.core.registry import AgentRegistry, hash_key
from app.main import app


ADMIN_KEY = "test-module5-admin-key"

REGISTERED_AGENT_ID = "registered-agent-01"
LEGACY_AGENT_ID = "legacy-agent-01"

REGISTERED_AGENT_NAME = "Module 5 Test Agent"
REGISTERED_AGENT_MODELS = ["gpt-4o-mini"]
REGISTERED_AGENT_BUDGET = 0.05

LEGACY_AGENT_KEY = "legacy-agent-test-secret"


class FakeAuditLedger:
    """Minimal audit dependency for proxy tests."""

    def __init__(self):
        self.entries = []

    async def record_best_effort(self, **kwargs):
        self.entries.append(kwargs)


def _error_code(response: httpx.Response) -> str | None:
    body = response.json()
    return body.get("error", {}).get("code")


def _agent_headers(agent_id: str, api_key: str) -> dict[str, str]:
    return {
        "X-Agent-ID": agent_id,
        "X-Agent-Key": api_key,
    }


def _admin_headers() -> dict[str, str]:
    return {"X-Admin-Key": ADMIN_KEY}


def _chat_payload(
    model: str = "gpt-4o-mini",
    content: str = "A unique test prompt",
) -> dict[str, Any]:
    return {
        "model": model,
        "messages": [
            {
                "role": "user",
                "content": content,
            }
        ],
    }


async def _chat(
    client: httpx.AsyncClient,
    agent_id: str,
    api_key: str,
    *,
    model: str = "gpt-4o-mini",
    content: str = "A unique test prompt",
) -> httpx.Response:
    return await client.post(
        "/v1/chat/completions",
        headers=_agent_headers(agent_id, api_key),
        json=_chat_payload(model=model, content=content),
    )


async def _register_agent(
    client: httpx.AsyncClient,
    *,
    agent_id: str = REGISTERED_AGENT_ID,
    name: str = REGISTERED_AGENT_NAME,
    daily_budget_usd: float = REGISTERED_AGENT_BUDGET,
    allowed_models: list[str] | None = None,
) -> dict[str, Any]:
    response = await client.post(
        "/v1/admin/agents",
        headers=_admin_headers(),
        json={
            "agent_id": agent_id,
            "name": name,
            "daily_budget_usd": daily_budget_usd,
            "allowed_models": (
                allowed_models
                if allowed_models is not None
                else REGISTERED_AGENT_MODELS
            ),
        },
    )

    assert response.status_code == 201, response.text
    return response.json()


@pytest_asyncio.fixture
async def gateway(tmp_path):
    """
    Isolated Module 5 test environment.

    - SQLite registry is unique to each test.
    - FakeRedis is unique to each test.
    - The upstream provider is mocked.
    - The audit ledger is replaced with a minimal test double.
    - The application settings dependency is overridden and restored.
    """

    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    await redis.flushall()

    registry_db = tmp_path / "module5-registry.db"
    registry = AgentRegistry(f"sqlite+aiosqlite:///{registry_db}")
    await registry.init()

    audit_ledger = FakeAuditLedger()

    upstream_calls = []

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        upstream_calls.append(request)

        return httpx.Response(
            status_code=200,
            headers={"content-type": "application/json"},
            json={
                "id": "chatcmpl-module5-test",
                "object": "chat.completion",
                "created": int(datetime.now(timezone.utc).timestamp()),
                "model": "gpt-4o-mini",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Mock upstream response",
                        },
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    upstream_client = httpx.AsyncClient(
        base_url="https://api.openai.com/v1/",
        transport=httpx.MockTransport(upstream_handler),
    )

    # Preserve the original dependency overrides and app state.
    previous_overrides = app.dependency_overrides.copy()

    state_names = (
        "redis",
        "agent_registry",
        "audit_ledger",
        "http_client",
    )

    missing = object()
    previous_state = {
        name: getattr(app.state, name, missing)
        for name in state_names
    }

    # Keep the application's real settings defaults, but isolate the
    # credentials and policy values relevant to these tests.
    settings = get_settings().model_copy(
        update={
            "admin_api_key": SecretStr(ADMIN_KEY),
            "agent_keys_json": {
                LEGACY_AGENT_ID: LEGACY_AGENT_KEY,
            },
            "allowed_models": [
                "gpt-4o",
                "gpt-4o-mini",
            ],
            "default_daily_budget_usd": 10.0,
            "loop_breaker_max_repeats": 100,
        }
    )

    app.dependency_overrides[get_settings] = lambda: settings

    app.state.redis = redis
    app.state.agent_registry = registry
    app.state.audit_ledger = audit_ledger
    app.state.http_client = upstream_client

    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
    ) as client:
        yield {
            "client": client,
            "redis": redis,
            "registry": registry,
            "settings": settings,
            "upstream_calls": upstream_calls,
            "audit_ledger": audit_ledger,
        }

    # Restore application globals before disposing test resources.
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)

    for name, previous_value in previous_state.items():
        if previous_value is missing:
            if hasattr(app.state, name):
                delattr(app.state, name)
        else:
            setattr(app.state, name, previous_value)

    await upstream_client.aclose()
    await registry.close()

    await redis.flushall()
    await redis.aclose()


# ---------------------------------------------------------------------------
# Admin authentication and secret handling
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_create_agent_requires_admin_key(gateway):
    client = gateway["client"]

    response = await client.post(
        "/v1/admin/agents",
        json={
            "agent_id": "unauthorized-agent",
            "name": "Unauthorized Agent",
            "daily_budget_usd": 1.0,
            "allowed_models": ["gpt-4o-mini"],
        },
    )

    assert response.status_code == 401
    assert _error_code(response) == "INVALID_ADMIN_CREDENTIALS"


@pytest.mark.asyncio
async def test_create_agent_rejects_invalid_admin_key(gateway):
    client = gateway["client"]

    response = await client.post(
        "/v1/admin/agents",
        headers={"X-Admin-Key": "incorrect-admin-key"},
        json={
            "agent_id": "unauthorized-agent",
            "name": "Unauthorized Agent",
            "daily_budget_usd": 1.0,
            "allowed_models": ["gpt-4o-mini"],
        },
    )

    assert response.status_code == 401
    assert _error_code(response) == "INVALID_ADMIN_CREDENTIALS"


@pytest.mark.asyncio
async def test_create_agent_returns_plaintext_key_once(gateway):
    client = gateway["client"]
    registry = gateway["registry"]

    created = await _register_agent(client)

    assert created["agent_id"] == REGISTERED_AGENT_ID
    assert created["name"] == REGISTERED_AGENT_NAME
    assert created["daily_budget_usd"] == REGISTERED_AGENT_BUDGET
    assert created["allowed_models"] == REGISTERED_AGENT_MODELS
    assert created["is_active"] is True

    # The generated key is returned by the create operation.
    api_key = created["api_key"]

    assert isinstance(api_key, str)
    assert api_key.startswith("sk-agent-")
    assert len(api_key) == len("sk-agent-") + 32

    # The plaintext key must not be the stored database value.
    record = await registry.get(REGISTERED_AGENT_ID)

    assert record is not None
    assert record.key_hash == hash_key(api_key)
    assert record.key_hash != api_key

    # Verify the stored value is a SHA-256 hex digest.
    assert len(record.key_hash) == 64
    int(record.key_hash, 16)


@pytest.mark.asyncio
async def test_agent_list_never_exposes_key_hash_or_plaintext_key(gateway):
    client = gateway["client"]

    created = await _register_agent(client)
    api_key = created["api_key"]

    response = await client.get(
        "/v1/admin/agents",
        headers=_admin_headers(),
    )

    assert response.status_code == 200

    body = response.json()
    assert "agents" in body

    matching_agents = [
        agent
        for agent in body["agents"]
        if agent["agent_id"] == REGISTERED_AGENT_ID
    ]

    assert len(matching_agents) == 1

    public_agent = matching_agents[0]

    assert "key_hash" not in public_agent
    assert "api_key" not in public_agent
    assert api_key not in json.dumps(body)

    # The prefix is permitted for identification, but not the secret.
    assert public_agent["key_prefix"] == api_key[:12]


@pytest.mark.asyncio
async def test_agent_list_requires_admin_key(gateway):
    client = gateway["client"]

    response = await client.get("/v1/admin/agents")

    assert response.status_code == 401
    assert _error_code(response) == "INVALID_ADMIN_CREDENTIALS"


# ---------------------------------------------------------------------------
# Registry-backed authentication and custom model policy
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_registered_agent_authenticates_with_generated_key(gateway):
    client = gateway["client"]

    created = await _register_agent(client)
    api_key = created["api_key"]

    response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        model="gpt-4o-mini",
        content="registered-agent-authentication-test",
    )

    assert response.status_code == 200
    assert response.json()["id"] == "chatcmpl-module5-test"
    assert len(gateway["upstream_calls"]) == 1


@pytest.mark.asyncio
async def test_registered_agent_rejects_invalid_key(gateway):
    client = gateway["client"]

    await _register_agent(client)

    response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        "sk-agent-wrong-key",
        content="invalid-registered-agent-key-test",
    )

    assert response.status_code == 401
    assert _error_code(response) == "INVALID_AGENT_CREDENTIALS"

    # Invalid credentials must never reach the upstream provider.
    assert gateway["upstream_calls"] == []


@pytest.mark.asyncio
async def test_registered_agent_is_restricted_to_custom_allowed_models(gateway):
    client = gateway["client"]

    created = await _register_agent(
        client,
        allowed_models=["gpt-4o-mini"],
    )
    api_key = created["api_key"]

    # The model explicitly assigned to this agent is allowed.
    allowed_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        model="gpt-4o-mini",
        content="custom-model-allowed-test",
    )

    assert allowed_response.status_code == 200

    # This model is globally permitted but not in this agent's custom list.
    blocked_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        model="gpt-4o",
        content="custom-model-blocked-test",
    )

    assert blocked_response.status_code == 403
    assert _error_code(blocked_response) == "MODEL_NOT_ALLOWED"

    # Only the allowed request should reach the upstream provider.
    assert len(gateway["upstream_calls"]) == 1


# ---------------------------------------------------------------------------
# Per-agent daily budget
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_registered_agent_uses_custom_daily_budget(gateway):
    client = gateway["client"]
    redis = gateway["redis"]

    created = await _register_agent(
        client,
        daily_budget_usd=REGISTERED_AGENT_BUDGET,
        allowed_models=["gpt-4o-mini"],
    )
    api_key = created["api_key"]

    # The agent starts below its budget and should be able to call upstream.
    allowed_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        model="gpt-4o-mini",
        content="custom-budget-allowed-test",
    )

    assert allowed_response.status_code == 200

    # Simulate the agent having consumed its complete daily allowance.
    from app.core.finops import spend_key

    await redis.set(
        spend_key(REGISTERED_AGENT_ID),
        str(REGISTERED_AGENT_BUDGET),
    )

    blocked_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        model="gpt-4o-mini",
        content="custom-budget-exhausted-test",
    )

    assert blocked_response.status_code == 402
    assert _error_code(blocked_response) == "DAILY_BUDGET_EXCEEDED"

    # The budget-blocked request must not be forwarded.
    assert len(gateway["upstream_calls"]) == 1


@pytest.mark.asyncio
async def test_registered_zero_budget_blocks_first_request(gateway):
    client = gateway["client"]

    created = await _register_agent(
        client,
        agent_id="zero-budget-agent",
        name="Zero Budget Agent",
        daily_budget_usd=0.0,
        allowed_models=["gpt-4o-mini"],
    )

    response = await _chat(
        client,
        "zero-budget-agent",
        created["api_key"],
        content="zero-budget-first-request-test",
    )

    assert response.status_code == 402
    assert _error_code(response) == "DAILY_BUDGET_EXCEEDED"
    assert gateway["upstream_calls"] == []


# ---------------------------------------------------------------------------
# Immediate revocation and reactivation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_revoked_agent_is_blocked_and_reactivation_restores_access(gateway):
    client = gateway["client"]

    created = await _register_agent(client)
    api_key = created["api_key"]

    # Confirm the agent is initially active.
    initial_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        content="before-revocation-test",
    )

    assert initial_response.status_code == 200

    # Revoke the agent through the admin API.
    revoke_response = await client.patch(
        f"/v1/admin/agents/{REGISTERED_AGENT_ID}",
        headers=_admin_headers(),
        json={"is_active": False},
    )

    assert revoke_response.status_code == 200
    assert revoke_response.json()["is_active"] is False

    # The next request must be blocked immediately.
    revoked_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        content="after-revocation-test",
    )

    assert revoked_response.status_code == 403
    assert _error_code(revoked_response) == "AGENT_REVOKED"

    # Reactivate the agent.
    reactivate_response = await client.patch(
        f"/v1/admin/agents/{REGISTERED_AGENT_ID}",
        headers=_admin_headers(),
        json={"is_active": True},
    )

    assert reactivate_response.status_code == 200
    assert reactivate_response.json()["is_active"] is True

    # The same key should work again after reactivation.
    restored_response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        api_key,
        content="after-reactivation-test",
    )

    assert restored_response.status_code == 200

    # Only the two successful calls should have reached upstream.
    assert len(gateway["upstream_calls"]) == 2


@pytest.mark.asyncio
async def test_revoked_agent_with_wrong_key_does_not_reveal_revocation(gateway):
    client = gateway["client"]

    created = await _register_agent(client)
    api_key = created["api_key"]

    revoke_response = await client.patch(
        f"/v1/admin/agents/{REGISTERED_AGENT_ID}",
        headers=_admin_headers(),
        json={"is_active": False},
    )

    assert revoke_response.status_code == 200

    # A caller without the real key must receive the generic auth failure,
    # not AGENT_REVOKED.
    response = await _chat(
        client,
        REGISTERED_AGENT_ID,
        "sk-agent-invalid-key",
        content="revocation-information-disclosure-test",
    )

    assert response.status_code == 401
    assert _error_code(response) == "INVALID_AGENT_CREDENTIALS"


@pytest.mark.asyncio
async def test_patch_agent_requires_admin_key(gateway):
    client = gateway["client"]

    created = await _register_agent(client)

    response = await client.patch(
        f"/v1/admin/agents/{created['agent_id']}",
        json={"is_active": False},
    )

    assert response.status_code == 401
    assert _error_code(response) == "INVALID_ADMIN_CREDENTIALS"


# ---------------------------------------------------------------------------
# Legacy .env agent compatibility
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_legacy_env_agent_not_in_registry_still_works(gateway):
    client = gateway["client"]
    registry = gateway["registry"]

    # Ensure this identity is not registered in the database.
    record = await registry.get(LEGACY_AGENT_ID)
    assert record is None

    response = await _chat(
        client,
        LEGACY_AGENT_ID,
        LEGACY_AGENT_KEY,
        model="gpt-4o",
        content="legacy-env-agent-compatibility-test",
    )

    assert response.status_code == 200
    assert response.json()["id"] == "chatcmpl-module5-test"
    assert len(gateway["upstream_calls"]) == 1


@pytest.mark.asyncio
async def test_legacy_env_agent_still_uses_global_model_policy(gateway):
    client = gateway["client"]

    # gpt-4o is in the global settings allow-list.
    allowed_response = await _chat(
        client,
        LEGACY_AGENT_ID,
        LEGACY_AGENT_KEY,
        model="gpt-4o",
        content="legacy-global-model-allowed-test",
    )

    assert allowed_response.status_code == 200

    # This model is not in the global settings allow-list.
    blocked_response = await _chat(
        client,
        LEGACY_AGENT_ID,
        LEGACY_AGENT_KEY,
        model="gpt-4.1",
        content="legacy-global-model-blocked-test",
    )

    assert blocked_response.status_code == 403
    assert _error_code(blocked_response) == "MODEL_NOT_ALLOWED"

    assert len(gateway["upstream_calls"]) == 1


@pytest.mark.asyncio
async def test_registered_agent_takes_precedence_over_env_fallback(gateway):
    client = gateway["client"]
    registry = gateway["registry"]

    # Create a registered agent with the same ID as an environment agent.
    # The registry record must take precedence over the .env key.
    record, registered_key = await registry.create(
        agent_id=LEGACY_AGENT_ID,
        name="Registry Overrides Environment",
        daily_budget_usd=1.0,
        allowed_models=["gpt-4o-mini"],
    )

    assert record.agent_id == LEGACY_AGENT_ID

    # The old environment key must no longer authenticate this ID.
    env_key_response = await _chat(
        client,
        LEGACY_AGENT_ID,
        LEGACY_AGENT_KEY,
        content="registry-precedence-env-key-test",
    )

    assert env_key_response.status_code == 401
    assert _error_code(env_key_response) == "INVALID_AGENT_CREDENTIALS"

    # The registry-issued key should authenticate and use the registry policy.
    registered_key_response = await _chat(
        client,
        LEGACY_AGENT_ID,
        registered_key,
        model="gpt-4o-mini",
        content="registry-precedence-registered-key-test",
    )

    assert registered_key_response.status_code == 200

    # Registry policy must reject a model that is only allowed globally.
    model_blocked_response = await _chat(
        client,
        LEGACY_AGENT_ID,
        registered_key,
        model="gpt-4o",
        content="registry-precedence-model-policy-test",
    )

    assert model_blocked_response.status_code == 403
    assert _error_code(model_blocked_response) == "MODEL_NOT_ALLOWED"

    assert len(gateway["upstream_calls"]) == 1