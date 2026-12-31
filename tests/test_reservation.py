import asyncio
import os
import tempfile
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import StreamingResponse

from app.core.config import Settings, get_settings
from app.core.errors import GatewayError
from app.core.finops import get_daily_spend, reserve_budget, settle_reservation
from app.main import create_app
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


@pytest.mark.asyncio
async def test_streaming_completion_and_midstream_disconnect_refund():
    abort_mode = {"active": False}
    stream_upstream = FastAPI()

    @stream_upstream.post("/chat/completions")
    async def mock_stream():
        async def gen():
            yield b'data: {"id":"1","choices":[{"delta":{"content":"chunk1"}}]}\r\n\r\n'
            if abort_mode["active"]:
                raise httpx.ReadError("client disconnected mid-stream")
            yield b'data: {"id":"1","choices":[],"usage":{"prompt_tokens":500,"completion_tokens":500}}\r\n\r\n'
            yield b"data: [DONE]\r\n\r\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    with tempfile.TemporaryDirectory() as tmpdir:
        os.environ["OPENAI_API_KEY"] = "sk-test-stream"
        os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{Path(tmpdir)/'stream.db'}"
        os.environ["REDIS_URL"] = "redis://localhost:6399/0"
        os.environ["REDIS_FAIL_OPEN"] = "true"
        get_settings.cache_clear()

        app = create_app()
        async with app.router.lifespan_context(app):
            fake_redis = FakeRedis()
            app.state.redis = fake_redis
            app.state.audit_ledger._redis = fake_redis
            await app.state.http_client.aclose()
            app.state.http_client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=stream_upstream),
                base_url="http://stream-upstream.local",
            )
            rec, key = await app.state.agent_registry.create(
                agent_id="stream-agent", name="Stream Agent", daily_budget_usd=0.01, allowed_models=["gpt-4o-mini"]
            )
            headers = {"X-Agent-Id": rec.agent_id, "X-Agent-Key": key}

            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gw.local") as gw:
                async with gw.stream("POST", "/v1/chat/completions", headers=headers, json={"model": "gpt-4o-mini", "stream": True, "max_tokens": 1000, "messages": [{"role": "user", "content": "stream full"}]}) as resp:
                    assert resp.status_code == 200
                    await resp.aread()
                assert await get_daily_spend(fake_redis, "stream-agent") == pytest.approx(0.000375)

                abort_mode["active"] = True
                try:
                    async with gw.stream("POST", "/v1/chat/completions", headers=headers, json={"model": "gpt-4o-mini", "stream": True, "max_tokens": 1000, "messages": [{"role": "user", "content": "stream abort"}]}) as resp:
                        await resp.aread()
                except Exception:
                    pass
                assert await get_daily_spend(fake_redis, "stream-agent") == pytest.approx(0.000375)
