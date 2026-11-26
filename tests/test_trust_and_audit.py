import pytest
import fakeredis.aioredis

from app.core.audit import AuditLedger


@pytest.fixture
async def audit_ledger(tmp_path):
    redis = fakeredis.aioredis.FakeRedis(
        decode_responses=True
    )

    await redis.flushall()

    db_path = tmp_path / "module3-audit.db"

    ledger = AuditLedger(
        f"sqlite+aiosqlite:///{db_path}",
        redis=redis,
    )

    yield ledger

    await ledger.close()

    await redis.flushall()
    await redis.aclose()