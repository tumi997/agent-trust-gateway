from datetime import datetime, timezone

import fakeredis.aioredis
import pytest
import pytest_asyncio

from app.core.config import Settings
from app.core.errors import GatewayError
from app.core.finops import (
    calculate_cost_usd,
    check_loop_breaker,
    compute_loop_hash,
    enforce_daily_budget,
    get_daily_spend,
    record_spend,
    record_usage_cost,
    run_preflight_checks,
    spend_key,
)


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-api-key")
    return Settings()


@pytest_asyncio.fixture
async def redis():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield client
    await client.aclose()


@pytest.mark.asyncio
async def test_loop_hash_is_stable_across_dict_key_order():
    first = [{"role": "user", "content": "hello"}]
    reordered = [{"content": "hello", "role": "user"}]
    assert compute_loop_hash("agent-001", "gpt-4o", first) == compute_loop_hash(
        "agent-001", "gpt-4o", reordered
    )


@pytest.mark.asyncio
async def test_loop_breaker_allows_five_and_blocks_sixth(redis, settings):
    messages = [{"role": "user", "content": "same request"}]

    for _ in range(5):
        await check_loop_breaker(redis, "agent-001", "gpt-4o", messages, settings)

    with pytest.raises(GatewayError) as exc:
        await check_loop_breaker(
            redis, "agent-001", "gpt-4o", messages, settings
        )

    assert exc.value.status_code == 429
    assert exc.value.code == "LOOP_CIRCUIT_BREAKER_TRIGGERED"
    assert exc.value.headers["Retry-After"]


@pytest.mark.asyncio
async def test_loop_breaker_isolated_by_agent_and_payload(redis, settings):
    await check_loop_breaker(
        redis, "agent-001", "gpt-4o", [{"content": "A"}], settings
    )
    # A different agent and a different message have independent counters.
    await check_loop_breaker(
        redis, "agent-002", "gpt-4o", [{"content": "A"}], settings
    )
    await check_loop_breaker(
        redis, "agent-001", "gpt-4o", [{"content": "B"}], settings
    )


@pytest.mark.asyncio
async def test_daily_budget_blocks_at_or_above_limit(redis, settings):
    agent_id = "budget-agent-001"
    await redis.set(spend_key(agent_id), str(settings.default_daily_budget_usd))

    with pytest.raises(GatewayError) as exc:
        await enforce_daily_budget(redis, agent_id, settings)

    assert exc.value.status_code == 402
    assert exc.value.code == "DAILY_BUDGET_EXCEEDED"


@pytest.mark.asyncio
async def test_daily_budget_allows_spend_below_limit(redis, settings):
    agent_id = "budget-agent-002"
    await redis.set(spend_key(agent_id), str(settings.default_daily_budget_usd - 0.01))
    await enforce_daily_budget(redis, agent_id, settings)


@pytest.mark.asyncio
async def test_record_spend_increments_daily_counter(redis):
    agent_id = "spend-agent-001"
    first = await record_spend(redis, agent_id, 0.25)
    second = await record_spend(redis, agent_id, 0.50)

    assert first == pytest.approx(0.25)
    assert second == pytest.approx(0.75)
    assert await get_daily_spend(redis, agent_id) == pytest.approx(0.75)


@pytest.mark.asyncio
async def test_spend_key_uses_utc_date():
    now = datetime(2026, 11, 26, 1, 2, tzinfo=timezone.utc)
    assert spend_key("agent-001", now) == "spend:agent-001:2026-11-26"


def test_model_pricing_prefers_gpt4o_mini_prefix(settings):
    cost = calculate_cost_usd("gpt-4o-mini-2024-07-18", 1000, 1000, settings)
    expected = (
        settings.price_gpt_4o_mini_input_per_1k
        + settings.price_gpt_4o_mini_output_per_1k
    )
    assert cost == pytest.approx(expected)


def test_unknown_model_uses_gpt4o_fallback(settings):
    cost = calculate_cost_usd("unknown-model", 1000, 1000, settings)
    expected = (
        settings.price_gpt_4o_input_per_1k
        + settings.price_gpt_4o_output_per_1k
    )
    assert cost == pytest.approx(expected)


@pytest.mark.asyncio
async def test_record_usage_cost_updates_daily_spend(redis, settings):
    agent_id = "usage-agent-001"
    cost = await record_usage_cost(
        redis,
        agent_id,
        "gpt-4o",
        {"prompt_tokens": 1000, "completion_tokens": 1000},
        settings,
    )
    assert cost == pytest.approx(
        settings.price_gpt_4o_input_per_1k
        + settings.price_gpt_4o_output_per_1k
    )
    assert await get_daily_spend(redis, agent_id) == pytest.approx(cost)


@pytest.mark.asyncio
async def test_preflight_checks_loop_before_budget(redis, settings):
    agent_id = "preflight-agent-001"
    messages = [{"role": "user", "content": "repeat"}]
    await redis.set(spend_key(agent_id), str(settings.default_daily_budget_usd))

    # The first call increments the loop counter, then detects the exhausted budget.
    with pytest.raises(GatewayError) as exc:
        await run_preflight_checks(
            redis, agent_id, "gpt-4o", messages, settings
        )

    assert exc.value.status_code == 402
    assert exc.value.code == "DAILY_BUDGET_EXCEEDED"
