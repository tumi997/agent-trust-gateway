# AI Agent Trust & FinOps Gateway (v0.4)

Module 1: core proxy. Module 2: Redis FinOps controls + hardening.
Module 3: agent authentication, policy firewall, hash-chained audit ledger.
Module 4: truncation-proof ledger anchor, executive dashboard, Python SDK.

## Run locally

```bash
docker run -d --name gw-redis -p 6379:6379 redis:7 --appendonly yes   # AOF: the head anchor must survive restarts
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                                    # set OPENAI_API_KEY and ADMIN_API_KEY
uvicorn app.main:app --reload --port 8000
```

Startup fails if Redis or the audit database is unreachable (Redis can be made optional with
`REDIS_FAIL_OPEN=true`). The SQLite ledger file `audit_ledger.db` is created in the working directory.

## Request pipeline

1. `X-Agent-ID` missing -> `401`; malformed (`^[a-zA-Z0-9_-]{3,64}$`) -> `400`
2. `X-Agent-Key` missing/wrong, or agent unknown -> `401 INVALID_AGENT_CREDENTIALS`
3. Body over 5 MB -> `413`; invalid JSON -> `400`
4. Model not in `ALLOWED_MODELS` -> `403 MODEL_NOT_ALLOWED`
5. Prompt contains a card number, US SSN, `sk-` key or `AKIA` key -> `403 PII_POLICY_VIOLATION`
6. More than 5 identical requests in 30 s -> `429 LOOP_CIRCUIT_BREAKER_TRIGGERED`
7. Daily budget exhausted -> `402 DAILY_BUDGET_EXCEEDED`
8. Forward upstream; price the usage; every outcome is appended to the audit ledger

## Audit ledger and truncation defense

Each ledger row is `entry_hash = SHA-256(prev_hash + canonical_json(record))`, starting from `"GENESIS"`.
After every committed write the newest `entry_hash` is also published to Redis at `audit:head_hash`.

`GET /v1/audit/verify` (header `X-Admin-Key`) re-hashes the whole chain, then compares with the anchor:

| `head_anchor`  | meaning                                                                 |
|----------------|-------------------------------------------------------------------------|
| `verified`     | database head == Redis head                                              |
| `redis_behind` | Redis head is an older row in the chain (a lagging write; benign)        |
| `absent`       | nothing published yet: truncation check skipped                          |
| `unavailable`  | Redis unreachable: truncation check skipped                              |

If the Redis head is **not in the database chain at all**, the response is
`{"valid": false, "code": "LEDGER_TRUNCATION_DETECTED", ...}`. Other failures use
`PREV_HASH_MISMATCH` (row deleted/inserted) and `ENTRY_HASH_MISMATCH` (row edited).

The write path also refuses to overwrite the anchor once it no longer matches the database: it logs
`audit_ledger_truncation_detected` at CRITICAL and keeps recording, but leaves the anchor alone so
the next ordinary request can't erase the evidence.

**After an incident or a deliberate reset** (e.g. you deleted `audit_ledger.db` in dev), the old
anchor is by design indistinguishable from an attack. Restore the database from backup, or, once you
accept the current state, run `redis-cli DEL audit:head_hash`; the next write re-anchors.

## Dashboard

Open `http://localhost:8000/dashboard`, enter `ADMIN_API_KEY`. The key lives in the tab's memory only.
It shows KPI cards, blocks by reason, a live feed of the 15 newest entries, and a **Verify Cryptographic Chain** button.

`GET /v1/dashboard/stats` (header `X-Admin-Key`) returns:

```json
{
  "generated_at": "2026-11-26T10:00:00+00:00",
  "total_requests": 12, "allowed": 8, "blocked": 4,
  "blocked_by_reason": {"PII_POLICY_VIOLATION": 2, "LOOP_CIRCUIT_BREAKER_TRIGGERED": 1,
                        "DAILY_BUDGET_EXCEEDED": 0, "INVALID_AGENT_CREDENTIALS": 0, "MODEL_NOT_ALLOWED": 1},
  "total_spend_usd": 0.00123456,
  "recent_entries": [{"id": 12, "request_id": "...", "timestamp": "...", "agent_id": "...", "model": "...",
                      "action": "BLOCKED", "reason_code": "MODEL_NOT_ALLOWED", "cost_usd": 0.0, "entry_hash": "..."}]
}
```

## Python SDK

```bash
pip install ./sdk
```

```python
from agent_trust import TrustedAgentClient, LoopBreakerError, BudgetExceededError, PolicyViolationError

client = TrustedAgentClient("http://localhost:8000", agent_id="agent-test-001", agent_key="sk-agent-secret-001")
try:
    reply = client.chat_completions("gpt-4o-mini", [{"role": "user", "content": "hi"}], temperature=0.2)
except LoopBreakerError as e:      # 429: e.retry_after seconds
    ...
except BudgetExceededError:        # 402
    ...
except PolicyViolationError as e:  # 403: e.code is PII_POLICY_VIOLATION or MODEL_NOT_ALLOWED
    ...
```

Also raised: `AuthenticationError` (401), `APIStatusError` (anything else non-2xx), `GatewayConnectionError`
(network/timeout); all subclass `AgentTrustError`. No automatic retries. `stream=True` is not supported yet.

## Known limitations

- The anchor lives in Redis: a Redis admin can rewrite it, and a Redis that loses its data (no persistence)
  reports `absent`. Run Redis with persistence and keep its credentials separate from the database's.
- Rows can still be forged by someone who can write the database AND the anchor.
- Streaming responses are not charged to the daily budget (their audit rows show `cost_usd` 0).
- Budget is checked before and charged after the call, so concurrent in-flight requests can overshoot it slightly.
- Dashboard stats are a full-table GROUP BY on every refresh; add rollup counters if the ledger gets large.
- The PII scan is a deterministic regex + Luhn heuristic over `messages`, not a full DLP engine.
- Admin routes share the API port and have no brute-force throttling: restrict them at the network edge.
- Dev credentials (`agent-test-001`) are accepted until `AGENT_KEYS_JSON` is set.