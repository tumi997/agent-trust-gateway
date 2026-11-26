# AI Agent Trust & FinOps Gateway (v0.3)

Module 1: core proxy. Module 2: Redis FinOps controls + hardening.
Module 3: agent authentication, deterministic policy firewall, hash-chained audit ledger.

## Run locally

```bash
docker run -d --name gw-redis -p 6379:6379 redis:7     # or any local Redis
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

## Try it

```bash
curl -s localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-Agent-ID: agent-test-001" -H "X-Agent-Key: sk-agent-secret-001" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'

# 403 PII_POLICY_VIOLATION
curl -s localhost:8000/v1/chat/completions -H "Content-Type: application/json" \
  -H "X-Agent-ID: agent-test-001" -H "X-Agent-Key: sk-agent-secret-001" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"my card is 4111 1111 1111 1111"}]}'

# Verify the audit chain
curl -s localhost:8000/v1/audit/verify -H "X-Admin-Key: $ADMIN_API_KEY"
# {"valid":true,"entries_checked":2,"head_hash":"..."}
```

Tamper check:

```bash
sqlite3 audit_ledger.db "UPDATE audit_ledger SET cost_usd = 0 WHERE id = 1;"
curl -s localhost:8000/v1/audit/verify -H "X-Admin-Key: $ADMIN_API_KEY"
# {"valid":false,"first_invalid_entry_id":1,"reason":"ENTRY_HASH_MISMATCH: ..."}
```

## Known limitations

- The ledger is tamper-*evident*, not tamper-proof: someone with write access to the database can
  recompute the entire chain. Periodically copy `head_hash` + `entries_checked` from the verify
  response to a store the database admin cannot write to; that also exposes tail truncation.
- Streaming responses are not charged to the daily budget (their audit rows show `cost_usd` 0).
- Budget is checked before and charged after the call, so concurrent in-flight requests can overshoot it slightly.
- The PII scan is a deterministic regex + Luhn heuristic over `messages`, not a full DLP engine.
- Dev credentials (`agent-test-001`) are accepted until `AGENT_KEYS_JSON` is set.