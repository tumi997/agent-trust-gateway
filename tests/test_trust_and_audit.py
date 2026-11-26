import json
import os
import sqlite3

import fakeredis.aioredis
import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select, text
from pydantic import SecretStr

os.environ.setdefault("OPENAI_API_KEY", "test-openai-api-key")

from app.core.audit import AuditEntry, AuditLedger, get_ledger
from app.core.config import get_settings
from app.core.finops import get_redis
from app.main import create_app


AGENT_ID = "agent-test-001"
AGENT_KEY = "sk-agent-secret-001"
ADMIN_KEY = "test-admin-secret"


def agent_headers(agent_id=AGENT_ID, key=AGENT_KEY):
    return {"X-Agent-ID": agent_id, "X-Agent-Key": key}


def valid_payload(message="Hello", model="gpt-4o"):
    return {
        "model": model,
        "messages": [{"role": "user", "content": message}],
    }


@pytest_asyncio.fixture
async def gateway(tmp_path):
    """A fully isolated app: fake Redis, temporary SQLite ledger, mocked upstream."""
    get_settings.cache_clear()
    settings = get_settings()
    settings.admin_api_key = SecretStr(ADMIN_KEY)
    settings.agent_keys_json = {AGENT_ID: AGENT_KEY}
    settings.allowed_models = ["gpt-4o", "gpt-4o-mini"]

    app = create_app()
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    db_path = tmp_path / "module3-audit.db"
    ledger = AuditLedger(f"sqlite+aiosqlite:///{db_path}")
    await ledger.init()

    upstream_requests = []

    def upstream_handler(request: httpx.Request) -> httpx.Response:
        upstream_requests.append(request)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [],
            },
        )

    app.state.redis = redis
    app.state.audit_ledger = ledger
    app.state.http_client = httpx.AsyncClient(
        base_url=settings.openai_base_url.rstrip("/") + "/",
        transport=httpx.MockTransport(upstream_handler),
        timeout=10.0,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_redis] = lambda: redis
    app.dependency_overrides[get_ledger] = lambda: ledger

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        yield {
            "client": client,
            "redis": redis,
            "ledger": ledger,
            "settings": settings,
            "db_path": db_path,
            "upstream_requests": upstream_requests,
        }

    app.dependency_overrides.clear()
    await app.state.http_client.aclose()
    await redis.aclose()
    await ledger.close()
    get_settings.cache_clear()


async def ledger_rows(ledger):
    async with ledger._sessionmaker() as session:
        result = await session.execute(
            select(AuditEntry).order_by(AuditEntry.id)
        )
        return list(result.scalars().all())


@pytest.mark.asyncio
async def test_missing_agent_key_is_rejected_and_audited_blocked(gateway):
    client = gateway["client"]
    response = await client.post(
        "/v1/chat/completions",
        headers={"X-Agent-ID": AGENT_ID},
        json=valid_payload(),
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_AGENT_CREDENTIALS"
    assert gateway["upstream_requests"] == []
    rows = await ledger_rows(gateway["ledger"])
    assert len(rows) == 1
    assert rows[0].action == "BLOCKED"
    assert rows[0].reason_code == "INVALID_AGENT_CREDENTIALS"


@pytest.mark.asyncio
async def test_wrong_agent_key_is_rejected_and_audited_blocked(gateway):
    response = await gateway["client"].post(
        "/v1/chat/completions",
        headers=agent_headers(key="definitely-the-wrong-secret"),
        json=valid_payload(),
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_AGENT_CREDENTIALS"
    assert gateway["upstream_requests"] == []
    rows = await ledger_rows(gateway["ledger"])
    assert len(rows) == 1
    assert rows[0].action == "BLOCKED"
    assert rows[0].reason_code == "INVALID_AGENT_CREDENTIALS"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sensitive_value", "finding_type"),
    [
        ("4111 1111 1111 1111", "CREDIT_CARD"),
        ("123-45-6789", "US_SSN"),
        ("sk-proj-1234567890abcdefghijkl", "SECRET_KEY_SK"),
        ("AKIA1234567890ABCDEF", "AWS_ACCESS_KEY"),
    ],
)
async def test_pii_prompt_is_blocked_and_raw_value_is_not_audited(
    gateway, sensitive_value, finding_type
):
    response = await gateway["client"].post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload(f"Please process this value: {sensitive_value}"),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "PII_POLICY_VIOLATION"
    assert gateway["upstream_requests"] == []

    rows = await ledger_rows(gateway["ledger"])
    assert len(rows) == 1
    row = rows[0]
    assert row.action == "BLOCKED"
    assert row.reason_code == "PII_POLICY_VIOLATION"

    # Audit records contain only decision metadata, never prompt text or matched values.
    persisted = " ".join(
        str(getattr(row, column.name))
        for column in AuditEntry.__table__.columns
    )
    assert sensitive_value not in persisted
    assert "Please process this value" not in persisted
    assert finding_type not in persisted


@pytest.mark.asyncio
async def test_unapproved_model_is_blocked(gateway):
    response = await gateway["client"].post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload("A harmless prompt", model="gpt-3.5-turbo"),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "MODEL_NOT_ALLOWED"
    assert gateway["upstream_requests"] == []
    rows = await ledger_rows(gateway["ledger"])
    assert len(rows) == 1
    assert rows[0].action == "BLOCKED"
    assert rows[0].reason_code == "MODEL_NOT_ALLOWED"


@pytest.mark.asyncio
async def test_admin_audit_verify_accepts_valid_hash_chain_after_allowed_and_blocked(
    gateway,
):
    client = gateway["client"]

    allowed = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload("ordinary safe prompt"),
    )
    blocked_pii = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload("My SSN is 123-45-6789"),
    )
    blocked_model = await client.post(
        "/v1/chat/completions",
        headers=agent_headers(),
        json=valid_payload("ordinary prompt", model="gpt-3.5-turbo"),
    )

    assert allowed.status_code == 200
    assert blocked_pii.status_code == 403
    assert blocked_model.status_code == 403

    verify = await client.get(
        "/v1/audit/verify", headers={"X-Admin-Key": ADMIN_KEY}
    )
    assert verify.status_code == 200
    body = verify.json()
    assert body["valid"] is True
    assert body["entries_checked"] == 3
    assert len(body["head_hash"]) == 64

    rows = await ledger_rows(gateway["ledger"])
    assert [row.action for row in rows] == ["ALLOWED", "BLOCKED", "BLOCKED"]


@pytest.mark.asyncio
async def test_audit_verify_detects_manual_sql_tampering(gateway):
    client = gateway["client"]
    for prompt in ("safe prompt one", "safe prompt two", "safe prompt three"):
        response = await client.post(
            "/v1/chat/completions",
            headers=agent_headers(),
            json=valid_payload(prompt),
        )
        assert response.status_code == 200

    before = await client.get(
        "/v1/audit/verify", headers={"X-Admin-Key": ADMIN_KEY}
    )
    assert before.status_code == 200
    assert before.json()["valid"] is True

    # Modify a hashed business field directly in SQLite, bypassing AuditLedger.
    async with gateway["ledger"]._engine.begin() as connection:
        await connection.execute(
            text(
                "UPDATE audit_ledger "
                "SET reason_code = 'MANUALLY_TAMPERED' WHERE id = 2"
            )
        )

    after = await client.get(
        "/v1/audit/verify", headers={"X-Admin-Key": ADMIN_KEY}
    )
    assert after.status_code == 200
    body = after.json()
    assert body["valid"] is False
    assert body["first_invalid_entry_id"] == 2
    assert "ENTRY_HASH_MISMATCH" in body["reason"]


@pytest.mark.asyncio
async def test_audit_verify_requires_admin_key(gateway):
    response = await gateway["client"].get("/v1/audit/verify")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_ADMIN_CREDENTIALS"
