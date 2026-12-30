import asyncio
import pytest
from app.core.config import Settings
from app.core.errors import GatewayError
from app.core.finops import get_daily_spend, reserve_budget, settle_reservation
from examples.kubeintellect_offline_poc import FakeRedis

@pytest.mark.asyncio
async def test_atomic_reservation_holds_strict_cap_under_concurrency():
    redis = FakeRedis()
    settings = Settings()
    payload = {"model": "gpt-4o-mini", "max_tokens": 1000, "messages": [{"role": "user", "content": "hello"}]}

    async def try_reserve():
        try:
            return await reserve_budget(redis, "agent-race", "gpt-4o-mini", payload, settings, daily_budget_usd=0.0010)
        except GatewayError:
            return None

    results = await asyncio.gather(*[try_reserve() for _ in range(6)])
    reserved = [r for r in results if r is not None]
    assert len(reserved) == 1
    assert await get_daily_spend(redis, "agent-race") <= 0.0010

@pytest.mark.asyncio
async def test_reservation_is_refunded_on_timeout_or_error():
    redis = FakeRedis()
    settings = Settings()
    payload = {"model": "gpt-4o-mini", "max_tokens": 1000, "messages": [{"role": "user", "content": "hello"}]}

    held = await reserve_budget(redis, "agent-refund", "gpt-4o-mini", payload, settings, daily_budget_usd=0.01)
    assert held > 0
    assert await get_daily_spend(redis, "agent-refund") == pytest.approx(held)

    await settle_reservation(redis, "agent-refund", held, 0.0)
    assert await get_daily_spend(redis, "agent-refund") == pytest.approx(0.0)
