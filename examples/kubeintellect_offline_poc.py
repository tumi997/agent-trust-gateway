"""Offline Proof-of-Concept for MSKazemi/kubeintellect#392.

Runs 100% offline with synthetic OpenAI-compatible responses, deterministic fake pricing,
an in-memory Redis store, and zero external credentials or cluster access. Demonstrates:
1. Normal request pass-through + cost metering
2. Simultaneous concurrent requests near a tight budget limit
3. Hard daily budget limit denial (402 DAILY_BUDGET_EXCEEDED)
4. Upstream timeout / cancellation handling (502/504)
5. Gateway / upstream outage propagation (502/503)
6. Tamper-evident SHA-256 audit chain verification
"""

import asyncio
import os
import tempfile
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

class _Pipe:
    def __init__(self, r): self.r, self.ops = r, []
    async def __aenter__(self): return self
    async def __aexit__(self, *a): self.ops.clear()
    def get(self, k): self.ops.append(("get", k)); return self
    def set(self, k, v, ex=None, nx=False): self.ops.append(("set", k, v, ex, nx)); return self
    def incr(self, k): self.ops.append(("incr", k)); return self
    def incrbyfloat(self, k, amt): self.ops.append(("incrbyfloat", k, amt)); return self
    def expire(self, k, s): self.ops.append(("expire", k, s)); return self
    def ttl(self, k): self.ops.append(("ttl", k)); return self
    async def execute(self):
        out = [await getattr(self.r, op[0])(*op[1:]) for op in self.ops]
        self.ops.clear()
        return out

class FakeRedis:
    def __init__(self): self.kv = {}
    def pipeline(self, transaction=True): return _Pipe(self)
    async def ping(self): return True
    async def get(self, k): return self.kv.get(k)
    async def set(self, k, v, ex=None, nx=False):
        if nx and k in self.kv: return None
        self.kv[k] = str(v); return True
    async def incr(self, k):
        v = int(self.kv.get(k, "0")) + 1; self.kv[k] = str(v); return v
    async def incrbyfloat(self, k, amt):
        v = float(self.kv.get(k, "0")) + float(amt); self.kv[k] = f"{v:.10f}"; return v
    async def expire(self, k, s): return k in self.kv
    async def ttl(self, k): return 60 if k in self.kv else -2
    async def delete(self, *ks): return sum(1 for k in ks if self.kv.pop(k, None) is not None)
    async def scan_iter(self, match="*"):
        import fnmatch
        for k in list(self.kv):
            if fnmatch.fnmatch(k, match): yield k
    async def aclose(self): pass


def build_synthetic_upstream() -> FastAPI:
    """Deterministic local OpenAI-compatible mock server (no external network calls)."""
    upstream = FastAPI()

    @upstream.post("/chat/completions")
    async def mock_chat(request: Request):
        body = await request.json()
        prompt = body.get("messages", [{}])[-1].get("content", "")
        if "SIMULATE_TIMEOUT" in prompt:
            await asyncio.sleep(2.5)
        if "SIMULATE_OUTAGE" in prompt:
            return JSONResponse(status_code=503, content={"error": {"message": "Upstream synthetic outage"}})
        return {
            "id": "chatcmpl-synthetic-001",
            "object": "chat.completion",
            "created": 1735330000,
            "model": body.get("model", "gpt-4o-mini"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": f"Synthetic ACK: {prompt[:40]}"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 500, "completion_tokens": 500, "total_tokens": 1000},
        }

    return upstream


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "poc_audit.db"
        os.environ["OPENAI_API_KEY"] = "sk-synthetic-offline-key"
        os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"
        os.environ["REDIS_URL"] = "redis://localhost:6399/0"
        os.environ["REDIS_FAIL_OPEN"] = "true"
        os.environ["AGENT_KEYS_JSON"] = "{}"
        os.environ["UPSTREAM_TIMEOUT_SECONDS"] = "0.5"

        from app.core.config import get_settings
        get_settings.cache_clear()

        from app.core.finops import get_daily_spend
        from app.main import create_app

        app = create_app()
        synthetic_upstream = build_synthetic_upstream()

        async with app.router.lifespan_context(app):
            fake_redis = FakeRedis()
            app.state.redis = fake_redis
            app.state.audit_ledger._redis = fake_redis

            await app.state.http_client.aclose()
            app.state.http_client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=synthetic_upstream),
                base_url="http://synthetic-upstream.local",
                timeout=0.5,
            )

            # Register a test scope with a tight $0.0010 daily budget cap ($0.000375/req at 500+500 gpt-4o-mini tokens)
            record, api_key = await app.state.agent_registry.create(
                agent_id="ki-scope-alpha",
                name="KubeIntellect Offline PoC Scope",
                daily_budget_usd=0.0010,
                allowed_models=["gpt-4o-mini"],
            )

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://aegis-gateway.local",
            ) as gw:
                headers = {
                    "X-Agent-Id": record.agent_id,
                    "X-Agent-Key": api_key,
                }

                # 1. Normal request ($0.000375 spent out of $0.0010 cap)
                r1 = await gw.post(
                    "/v1/chat/completions",
                    headers=headers,
                    json={"model": "gpt-4o-mini", "max_tokens": 1000, "messages": [{"role": "user", "content": "Check pod status #1"}]},
                )
                print(f"[1] Normal request        -> HTTP {r1.status_code}")

                # 2. Simultaneous requests near the remaining $0.000625 budget limit
                tasks = [
                    gw.post(
                        "/v1/chat/completions",
                        headers=headers,
                        json={"model": "gpt-4o-mini", "max_tokens": 1000, "messages": [{"role": "user", "content": f"Concurrent check #{i}"}]},
                    )
                    for i in range(2, 6)
                ]
                results = await asyncio.gather(*tasks)
                print("[2] Concurrent near-limit ->", [f"HTTP {r.status_code}" for r in results])

                # 3. Denied request once limit is exhausted
                r_denied = await gw.post(
                    "/v1/chat/completions",
                    headers=headers,
                    json={"model": "gpt-4o-mini", "max_tokens": 1000, "messages": [{"role": "user", "content": "Over-budget call"}]},
                )
                err_code = r_denied.json().get("error", {}).get("code")
                final_spent = await get_daily_spend(fake_redis, record.agent_id)
                print(f"[3] Over-budget request   -> HTTP {r_denied.status_code} ({err_code}) | total_settled=${final_spent:.6f} <= $0.001000")

                # Register a second scope with generous budget to test timeout & outage behavior
                rec2, key2 = await app.state.agent_registry.create(
                    agent_id="ki-scope-resilience",
                    name="KubeIntellect Resilience Scope",
                    daily_budget_usd=10.0,
                    allowed_models=["gpt-4o-mini"],
                )
                h2 = {"X-Agent-Id": rec2.agent_id, "X-Agent-Key": key2}

                # 4. Upstream timeout / cancellation
                r_to = await gw.post(
                    "/v1/chat/completions",
                    headers=h2,
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "SIMULATE_TIMEOUT"}]},
                )
                print(f"[4] Upstream timeout      -> HTTP {r_to.status_code}")

                # 5. Gateway / upstream outage
                r_out = await gw.post(
                    "/v1/chat/completions",
                    headers=h2,
                    json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "SIMULATE_OUTAGE"}]},
                )
                print(f"[5] Upstream outage       -> HTTP {r_out.status_code}")

                # 6. Verify tamper-evident SHA-256 audit chain integrity
                verify_res = await app.state.audit_ledger.verify_chain()
                print(f"[6] Audit chain verify    -> {verify_res}")


if __name__ == "__main__":
    asyncio.run(main())
