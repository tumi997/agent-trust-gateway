"""POST /v1/sandbox/keys: free, capped, rate-limited self-serve keys.

Each test boots the real app (lifespan included) against a throwaway SQLite file and an in-memory
Redis, so the endpoint, the agent registry and the gateway's auth path are exercised together.
Nothing here reaches OpenAI: the one gateway call below is rejected by policy before any upstream request.
"""

import json
import os
import re
import time

import pytest

os.environ.setdefault("OPENAI_API_KEY", "sk-test-not-a-real-key")

from fastapi.testclient import TestClient  # noqa: E402

from app.api.dashboard import client_ip, ip_bucket  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.main import app  # noqa: E402

ADMIN = {"X-Admin-Key": "test-admin-key"}


# --------------------------------------------------------------------------- #
# Redis stand-in: fakeredis when installed, otherwise a tiny in-memory fake of the calls we use
# --------------------------------------------------------------------------- #
class _Pipe:
    def __init__(self, redis):
        self.redis, self.ops = redis, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def set(self, key, value, ex=None, nx=False):
        self.ops.append(("set", key, value, ex, nx))
        return self

    def incr(self, key):
        self.ops.append(("incr", key))
        return self

    def ttl(self, key):
        self.ops.append(("ttl", key))
        return self

    async def execute(self):
        r = self.redis
        results = []
        for op, key, *rest in self.ops:
            if op == "set":
                value, ex, nx = rest
                results.append(None if nx and r._alive(key) else r._put(key, str(value), ex))
            elif op == "incr":
                r._put(key, str(int(r._data[key][0]) + 1), None, keep_ttl=True)
                results.append(int(r._data[key][0]))
            else:
                results.append(r._ttl(key))
        return results


class _MiniRedis:
    def __init__(self):
        self._data = {}

    def _alive(self, key):
        item = self._data.get(key)
        if item and item[1] is not None and item[1] <= time.monotonic():
            del self._data[key]
            item = None
        return item is not None

    def _put(self, key, value, ex, keep_ttl=False):
        expiry = self._data[key][1] if keep_ttl and key in self._data else (time.monotonic() + ex if ex else None)
        self._data[key] = (value, expiry)
        return True

    def _ttl(self, key):
        if not self._alive(key):
            return -2
        expiry = self._data[key][1]
        return -1 if expiry is None else max(int(expiry - time.monotonic()), 0)

    async def ping(self):
        return True

    async def aclose(self):
        return None

    async def get(self, key):
        return self._data[key][0] if self._alive(key) else None

    async def set(self, key, value, ex=None, nx=False):
        return None if nx and self._alive(key) else self._put(key, str(value), ex)

    async def decr(self, key):
        self._put(key, str(int(self._data[key][0]) - 1), None, keep_ttl=True)
        return int(self._data[key][0])

    def pipeline(self, transaction=True):
        return _Pipe(self)


def _make_redis():
    try:
        from fakeredis import aioredis as fake_aioredis

        return fake_aioredis.FakeRedis(decode_responses=True)
    except ImportError:
        return _MiniRedis()


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #
def _booted_client(tmp_path, monkeypatch, **env):
    settings_env = {
        "DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path / 'sandbox.db'}",
        "ADMIN_API_KEY": "test-admin-key",
        "AGENT_KEYS_JSON": "{}",
        **env,
    }
    for name, value in settings_env.items():
        monkeypatch.setenv(name, str(value))
    get_settings.cache_clear()
    monkeypatch.setattr("app.main.aioredis.from_url", lambda *a, **k: _make_redis())
    return TestClient(app)


@pytest.fixture()
def sandbox_client(tmp_path, monkeypatch):
    """Direct connection: no proxy in front, so the socket address is the client."""
    with _booted_client(tmp_path, monkeypatch) as client:
        yield client
    get_settings.cache_clear()


@pytest.fixture()
def proxied_client(tmp_path, monkeypatch):
    """One trusted reverse proxy (like Railway's edge) in front of the app."""
    with _booted_client(tmp_path, monkeypatch, TRUSTED_PROXY_HOPS=1) as client:
        yield client
    get_settings.cache_clear()


@pytest.fixture()
def tiny_capacity_client(tmp_path, monkeypatch):
    with _booted_client(tmp_path, monkeypatch, TRUSTED_PROXY_HOPS=1, SANDBOX_MAX_KEYS_PER_DAY=2) as client:
        yield client
    get_settings.cache_clear()


def _mint(client, forwarded_for=None):
    return client.post("/v1/sandbox/keys", headers={"X-Forwarded-For": forwarded_for} if forwarded_for else {})


def _agents(client):
    return client.get("/v1/admin/agents", headers=ADMIN).json()["agents"]


# --------------------------------------------------------------------------- #
# The endpoint
# --------------------------------------------------------------------------- #
def test_sandbox_key_is_issued_and_capped_at_50_cents(sandbox_client):
    response = _mint(sandbox_client)
    assert response.status_code == 200
    body = response.json()

    assert set(body) == {"agent_id", "api_key", "daily_limit_usd"}
    assert re.fullmatch(r"sandbox-[0-9a-f]{8}", body["agent_id"])
    assert re.fullmatch(r"sk-agent-[0-9a-f]{32}", body["api_key"])
    assert body["daily_limit_usd"] == 0.5
    assert response.headers["cache-control"] == "no-store"          # the body holds a secret

    agents = _agents(sandbox_client)
    assert len(agents) == 1
    agent = agents[0]
    assert agent["agent_id"] == body["agent_id"]
    assert agent["name"] == "Self-Serve Sandbox Agent"
    assert agent["daily_budget_usd"] == 0.5                          # the registry-enforced $0.50 cap
    assert agent["allowed_models"] == ["gpt-4o-mini"]
    assert agent["is_active"] is True
    assert agent["key_prefix"] == body["api_key"][:12]
    assert body["api_key"] not in json.dumps(agents)                 # the raw key is shown exactly once


def test_sandbox_key_authenticates_and_is_limited_to_gpt_4o_mini(sandbox_client):
    body = _mint(sandbox_client).json()
    headers = {"X-Agent-ID": body["agent_id"], "X-Agent-Key": body["api_key"]}
    request = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}

    # Authenticated (not 401) but the agent's own model list blocks gpt-4o, before any upstream call.
    blocked = sandbox_client.post("/v1/chat/completions", headers=headers, json=request)
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "MODEL_NOT_ALLOWED"

    wrong_key = sandbox_client.post(
        "/v1/chat/completions", headers={**headers, "X-Agent-Key": "sk-agent-" + "0" * 32}, json=request
    )
    assert wrong_key.status_code == 401


def test_fourth_sandbox_key_from_one_ip_is_rate_limited(sandbox_client):
    issued = [_mint(sandbox_client) for _ in range(3)]
    assert [r.status_code for r in issued] == [200, 200, 200]
    assert len({r.json()["agent_id"] for r in issued}) == 3
    assert len({r.json()["api_key"] for r in issued}) == 3

    fourth = _mint(sandbox_client)
    assert fourth.status_code == 429
    assert fourth.json()["error"]["code"] == "SANDBOX_RATE_LIMITED"
    assert 0 < int(fourth.headers["retry-after"]) <= 24 * 60 * 60
    assert "api_key" not in fourth.text
    assert len(_agents(sandbox_client)) == 3                         # the refused request created nothing


# --------------------------------------------------------------------------- #
# Per-client limits behind a proxy, and the global ceiling
# --------------------------------------------------------------------------- #
def test_rate_limit_is_per_client_ip_and_not_forgeable(proxied_client):
    visitor_a, visitor_b = "203.0.113.7", "198.51.100.9"
    assert [_mint(proxied_client, visitor_a).status_code for _ in range(3)] == [200, 200, 200]
    assert _mint(proxied_client, visitor_a).status_code == 429

    assert _mint(proxied_client, visitor_b).status_code == 200       # a different visitor is unaffected

    # Prepending a fake address doesn't help: only the entry our trusted proxy appended is believed.
    assert _mint(proxied_client, f"192.0.2.55, {visitor_a}").status_code == 429


def test_ipv6_clients_share_a_limit_across_their_64_prefix(proxied_client):
    assert [_mint(proxied_client, f"2001:db8:1:2::{n}").status_code for n in (1, 2, 3)] == [200, 200, 200]
    assert _mint(proxied_client, "2001:db8:1:2:ffff::9").status_code == 429
    assert _mint(proxied_client, "2001:db8:1:3::1").status_code == 200   # a different /64


def test_global_daily_ceiling_stops_new_keys_even_from_fresh_ips(tiny_capacity_client):
    assert _mint(tiny_capacity_client, "203.0.113.1").status_code == 200
    assert _mint(tiny_capacity_client, "203.0.113.2").status_code == 200

    capped = _mint(tiny_capacity_client, "203.0.113.3")
    assert capped.status_code == 503
    assert capped.json()["error"]["code"] == "SANDBOX_CAPACITY_REACHED"
    assert int(capped.headers["retry-after"]) > 0
    assert len(_agents(tiny_capacity_client)) == 2


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "forwarded, peer, hops, expected",
    [
        (None, "10.0.0.1", 0, "10.0.0.1"),
        ("1.2.3.4", "10.0.0.1", 0, "10.0.0.1"),                      # hops=0: header ignored
        ("1.2.3.4", "10.0.0.1", 1, "1.2.3.4"),
        ("9.9.9.9, 1.2.3.4", "10.0.0.1", 1, "1.2.3.4"),              # forged left entry ignored
        ("9.9.9.9, 1.2.3.4, 10.1.1.1", "10.0.0.1", 2, "1.2.3.4"),
        ("1.2.3.4", "10.0.0.1", 2, "10.0.0.1"),                      # fewer entries than proxies: don't guess
        ("", "10.0.0.1", 1, "10.0.0.1"),
        (None, None, 0, "unknown"),
    ],
)
def test_client_ip_trusts_only_the_proxies_we_run(forwarded, peer, hops, expected):
    assert client_ip(forwarded, peer, hops) == expected


def test_ip_bucket_normalises_addresses_and_never_exposes_them():
    assert ip_bucket("1.2.3.4") == ip_bucket("1.2.3.4:51234")                    # port stripped
    assert ip_bucket("::ffff:1.2.3.4") == ip_bucket("1.2.3.4")                   # v4-mapped v6
    assert ip_bucket("2001:db8::1") == ip_bucket("2001:db8::2") == ip_bucket("[2001:db8::3]:443")
    assert ip_bucket("2001:db8::1") != ip_bucket("2001:db9::1")
    assert ip_bucket("1.2.3.4") != ip_bucket("1.2.3.5")
    assert re.fullmatch(r"[0-9a-f]{32}", ip_bucket("testclient"))                # non-IP peers still bucket
    assert "1.2.3.4" not in ip_bucket("1.2.3.4")