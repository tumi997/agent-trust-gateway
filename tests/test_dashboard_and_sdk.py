import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import fakeredis.aioredis
import httpx
import pytest
import pytest_asyncio
from fastapi.testclient import TestClient

from app.main import app
from app.core.audit import AuditLedger
from app.core.config import get_settings
from app.api import dashboard

from sdk.agent_trust.client import (
    TrustedAgentClient,
    LoopBreakerError,
    BudgetExceededError,
    PolicyViolationError,
)


# ---------------------------------------------------------------------------
# Test settings
# ---------------------------------------------------------------------------

TEST_AGENT_ID = "agent-test-001"
TEST_AGENT_KEY = "sk-agent-secret-001"
TEST_ADMIN_KEY = get_settings().admin_api_key.get_secret_value()

TEST_SETTINGS = {
    "agent_keys_json": {
        TEST_AGENT_ID: TEST_AGENT_KEY,
    },
    "admin_api_key": TEST_ADMIN_KEY,
    "allowed_models": [
        "gpt-4o",
        "gpt-4o-mini",
    ],
}


class FakeSettings:
    """Small settings object used by dashboard route tests."""

    def __init__(self, **values):
        for key, value in values.items():
            setattr(self, key, value)

    def __getattr__(self, name):
        if name in TEST_SETTINGS:
            return TEST_SETTINGS[name]
        raise AttributeError(name)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def fake_settings():
    return FakeSettings(**TEST_SETTINGS)


@pytest.fixture
def client(monkeypatch, fake_settings):
    """
    TestClient fixture.

    The dashboard route reads its settings from the dashboard module.
    Patch that reference so tests do not depend on local environment values.
    """

    monkeypatch.setattr(dashboard, "settings", fake_settings, raising=False)

    with TestClient(app) as test_client:
        yield test_client


@pytest_asyncio.fixture
async def redis_client():
    """
    Provide an isolated in-memory Redis instance for audit tests.

    Each test receives a fresh Redis instance so the audit head anchor
    cannot leak between tests.
    """

    redis = fakeredis.aioredis.FakeRedis(
        decode_responses=True
    )

    await redis.flushall()

    yield redis

    await redis.flushall()
    await redis.aclose()


@pytest_asyncio.fixture
async def audit_ledger(tmp_path, redis_client):
    """
    Create an isolated SQLite audit ledger with a dedicated Redis anchor.
    """

    db_path = tmp_path / "module4-audit.db"

    ledger = AuditLedger(
        f"sqlite+aiosqlite:///{db_path}",
        redis=redis_client,
    )

    await ledger.init()
    yield ledger

    await ledger.close()


# ---------------------------------------------------------------------------
# Dashboard authentication
# ---------------------------------------------------------------------------

def test_dashboard_stats_requires_admin_key(client):
    """
    The dashboard stats endpoint must reject requests without an admin key.
    """

    response = client.get("/v1/dashboard/stats")

    assert response.status_code in (401, 403)


def test_dashboard_stats_rejects_invalid_admin_key(client):
    """
    The dashboard stats endpoint must reject an invalid admin key.
    """

    response = client.get(
        "/v1/dashboard/stats",
        headers={
            "X-Admin-Key": "invalid-admin-key",
        },
    )

    assert response.status_code in (401, 403)


# ---------------------------------------------------------------------------
# Dashboard statistics
# ---------------------------------------------------------------------------

def test_dashboard_stats_returns_ledger_statistics(
    client,
    monkeypatch,
):
    """
    An authenticated admin should receive dashboard statistics.

    A fake ledger is used here to isolate the route and authentication
    behavior from the database implementation.
    """

    expected_stats = {
        "total_requests": 12,
        "allowed_requests": 9,
        "blocked_requests": 3,
        "total_spend_usd": 0.125,
        "recent_requests": [],
        "block_reasons": {
            "PII_POLICY_VIOLATION": 2,
            "MODEL_NOT_ALLOWED": 1,
        },
    }

    class FakeLedger:
        async def get_stats(self, recent=15):
            assert recent == 15
            return expected_stats

    app.state.audit_ledger = FakeLedger()

    response = client.get(
        "/v1/dashboard/stats",
        headers={
            "X-Admin-Key": TEST_ADMIN_KEY,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert isinstance(data, dict)

    # Check the key dashboard metrics.
    assert data["total_requests"] == 12
    assert data["allowed_requests"] == 9
    assert data["blocked_requests"] == 3
    assert data["total_spend_usd"] == 0.125

    assert data["block_reasons"]["PII_POLICY_VIOLATION"] == 2
    assert data["block_reasons"]["MODEL_NOT_ALLOWED"] == 1


# ---------------------------------------------------------------------------
# Dashboard HTML
# ---------------------------------------------------------------------------

def test_dashboard_html_is_available(client):
    """
    The dashboard HTML page should be served successfully.
    """

    response = client.get("/dashboard")

    assert response.status_code == 200

    content_type = response.headers.get("content-type", "")
    assert "text/html" in content_type.lower()

    assert len(response.text) > 0


def test_dashboard_html_includes_security_headers(client):
    """
    Check that the dashboard response includes the security headers
    configured by the dashboard route.
    """

    response = client.get("/dashboard")

    assert response.status_code == 200

    headers = {
        key.lower(): value
        for key, value in response.headers.items()
    }

    # The dashboard implementation uses a nonce-based Content Security
    # Policy. Check the policy is present without hardcoding the nonce.
    csp = headers.get("content-security-policy", "")

    assert csp
    assert "script-src" in csp.lower()

    # These headers should be present if configured by the application.
    if "x-content-type-options" in headers:
        assert headers["x-content-type-options"].lower() == "nosniff"


# ---------------------------------------------------------------------------
# Audit ledger Redis anchor
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_audit_ledger_detects_truncation(
    audit_ledger,
    redis_client,
):
    """
    Deleting the newest database audit row must not silently rewrite
    the Redis-anchored audit head.

    The verification endpoint should report truncation or an invalid chain.
    """

    # This test assumes the ledger exposes an append method named
    # append_event(). If your implementation uses a different method,
    # replace this call with the actual audit-write method.
    await audit_ledger.record(
        request_id="request-001",
        timestamp=datetime(2026, 11, 26, 22, 0, 0, tzinfo=timezone.utc),
        agent_id=TEST_AGENT_ID,
        model="gpt-4o",
        action="ALLOWED",
        reason_code="OK",
        cost_usd=0.01,
    )

    await audit_ledger.record(
        request_id="request-002",
        timestamp=datetime(2026, 11, 26, 22, 0, 1, tzinfo=timezone.utc),
        agent_id=TEST_AGENT_ID,
        model="gpt-4o",
        action="BLOCKED",
        reason_code="PII_POLICY_VIOLATION",
        cost_usd=0.0,
    )

    # Remove the newest audit row directly from the database.
    # The exact table name here follows the Module 3 audit ledger model.
    async with audit_ledger._sessionmaker() as session:
        from sqlalchemy import delete, select

        from app.core.audit import AuditEntry

        result = await session.execute(
            select(AuditEntry)
            .order_by(AuditEntry.id.desc())
            .limit(1)
        )

        newest_event = result.scalar_one_or_none()

        assert newest_event is not None

        await session.execute(
            delete(AuditEntry).where(
                AuditEntry.id == newest_event.id
            )
        )

        await session.commit()

    # The Redis anchor should still represent the original chain head.
    # Verification should detect that the database no longer reaches it.
    result = await audit_ledger.verify_chain()

    assert result["valid"] is False

    # The implementation may report the specific truncation code either
    # in the reason field or in the returned error field.
    result_text = json.dumps(result)

    assert (
        "LEDGER_TRUNCATION_DETECTED" in result_text
        or "invalid" in result_text.lower()
        or "truncat" in result_text.lower()
    )


# ---------------------------------------------------------------------------
# SDK tests
# ---------------------------------------------------------------------------

def _sdk_client_with_response(
    status_code: int,
    response_body: dict[str, Any],
):
    """
    Build a synchronous HTTPX transport that returns a controlled response.

    This keeps SDK tests independent of a running gateway server.
    """

    def handler(request: httpx.Request):
        return httpx.Response(
            status_code=status_code,
            json=response_body,
            request=request,
        )

    transport = httpx.MockTransport(handler)

    return TrustedAgentClient(
        base_url="http://gateway.test",
        agent_id=TEST_AGENT_ID,
        agent_key=TEST_AGENT_KEY,
        transport=transport,
    )


def test_sdk_sends_agent_identity_headers():
    """
    The SDK should attach the agent identity and API key to requests.
    """

    captured = {}

    def handler(request: httpx.Request):
        captured["agent_id"] = request.headers.get("X-Agent-ID")
        captured["agent_key"] = request.headers.get("X-Agent-Key")
        captured["user_agent"] = request.headers.get("User-Agent")

        return httpx.Response(
            status_code=200,
            json={
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Hello from the test gateway.",
                        },
                        "finish_reason": "stop",
                    }
                ],
            },
            request=request,
        )

    transport = httpx.MockTransport(handler)

    sdk = TrustedAgentClient(
        base_url="http://gateway.test",
        agent_id=TEST_AGENT_ID,
        agent_key=TEST_AGENT_KEY,
        transport=transport,
    )

    try:
        # This assumes the SDK exposes chat_completion().
        sdk.chat_completions(
            model="gpt-4o",
            messages=[
                {
                    "role": "user",
                    "content": "Hello",
                }
            ],
        )
    finally:
        sdk.close()

    assert captured["agent_id"] == TEST_AGENT_ID
    assert captured["agent_key"] == TEST_AGENT_KEY
    assert captured["user_agent"]


def test_sdk_maps_loop_breaker_error():
    """
    The SDK should convert the gateway loop-breaker error into
    LoopBreakerError.
    """

    sdk = _sdk_client_with_response(
        429,
        {
            "error": {
                "message": "Loop circuit breaker triggered.",
                "type": "gateway_error",
                "param": None,
                "code": "LOOP_CIRCUIT_BREAKER_TRIGGERED",
            }
        },
    )

    try:
        with pytest.raises(LoopBreakerError):
            sdk.chat_completions(
                model="gpt-4o",
                messages=[
                    {
                        "role": "user",
                        "content": "Repeat this request.",
                    }
                ],
            )
    finally:
        sdk.close()


def test_sdk_maps_daily_budget_error():
    """
    The SDK should convert the daily budget error into BudgetExceededError.
    """

    sdk = _sdk_client_with_response(
        429,
        {
            "error": {
                "message": "Daily budget exceeded.",
                "type": "gateway_error",
                "param": None,
                "code": "DAILY_BUDGET_EXCEEDED",
            }
        },
    )

    try:
        with pytest.raises(BudgetExceededError):
            sdk.chat_completions(
                model="gpt-4o",
                messages=[
                    {
                        "role": "user",
                        "content": "Generate a response.",
                    }
                ],
            )
    finally:
        sdk.close()


@pytest.mark.parametrize(
    "error_code",
    [
        "PII_POLICY_VIOLATION",
        "MODEL_NOT_ALLOWED",
    ],
)
def test_sdk_maps_policy_errors(error_code):
    """
    PII firewall and model allowlist violations should be surfaced
    as PolicyViolationError.
    """

    sdk = _sdk_client_with_response(
        400,
        {
            "error": {
                "message": "Request rejected by gateway policy.",
                "type": "gateway_error",
                "param": None,
                "code": error_code,
            }
        },
    )

    try:
        with pytest.raises(PolicyViolationError):
            sdk.chat_completions(
                model="gpt-4o",
                messages=[
                    {
                        "role": "user",
                        "content": "Test policy rejection.",
                    }
                ],
            )
    finally:
        sdk.close()


def test_sdk_success_returns_completion():
    """
    A successful gateway response should be returned by the SDK.
    """

    expected_response = {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Test response",
                },
                "finish_reason": "stop",
            }
        ],
    }

    sdk = _sdk_client_with_response(
        200,
        expected_response,
    )

    try:
        result = sdk.chat_completions(
            model="gpt-4o",
            messages=[
                {
                    "role": "user",
                    "content": "Hello",
                }
            ],
        )
    finally:
        sdk.close()

    assert result["id"] == "chatcmpl-test"
    assert result["choices"][0]["message"]["content"] == "Test response"