# AI Agent Trust & FinOps Gateway (v0.2)

Module 1: core proxy interceptor. Module 2: Redis FinOps controls + hardening.

## Run locally

```bash
docker run -d --name gw-redis -p 6379:6379 redis:7     # or any local Redis
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                                    # set OPENAI_API_KEY
uvicorn app.main:app --reload --port 8000
```

The app refuses to start if Redis is unreachable (unless `REDIS_FAIL_OPEN=true`).

## Request pipeline

1. `X-Agent-ID` missing -> `401`; not matching `^[a-zA-Z0-9_-]{3,64}$` -> `400`
2. Body over 5 MB -> `413`; invalid JSON -> `400`
3. More than 5 identical `(agent, model, messages)` requests in 30 s -> `429 LOOP_CIRCUIT_BREAKER_TRIGGERED`
4. Agent's UTC-day spend (`spend:{agent_id}:{YYYY-MM-DD}`) at or over budget -> `402 DAILY_BUDGET_EXCEEDED`
5. Forward upstream; for non-streaming responses, price the usage and add it to the agent's spend

## Try it

```bash
curl -s localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" -H "X-Agent-ID: support-bot-01" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'

redis-cli get "spend:support-bot-01:$(date -u +%F)"      # accumulated USD today
```

## Known limitations

- Streaming responses are not charged to the daily budget (usage is logged only if the client sets
  `stream_options.include_usage`).
- Budget is checked before and charged after the call, so concurrent in-flight requests can overshoot it slightly.