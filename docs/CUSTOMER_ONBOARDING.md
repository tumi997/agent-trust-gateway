# Customer onboarding: 60 seconds to a governed AI agent

Every OpenAI call your agents make goes through the **Agent Trust & FinOps Gateway**. It
authenticates each agent, blocks sensitive data and unapproved models, stops runaway loops and
overspend, and writes a tamper-evident audit record of every decision.

## What you need from your gateway administrator

| Item | Example | Notes |
|---|---|---|
| Gateway URL | `https://gateway.example.com` | HTTPS only |
| Agent ID | `stripe-billing` | 3-64 characters: letters, digits, `_`, `-` |
| Agent key | `sk-agent-9f2c...` | Shown **once** at registration. Store it in your secret manager. |

Your administrator also sets your agent's **allowed models** and **daily budget (USD)**.

> **Administrators:** open `/dashboard`, enter the admin key, click **+ Register New Agent**, and copy
> the key. Or: `curl -X POST $GATEWAY_URL/v1/admin/agents -H "X-Admin-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" -d '{"agent_id":"stripe-billing","name":"Stripe Billing Agent","daily_budget_usd":25,"allowed_models":["gpt-4o-mini"]}'`

## 1. Point your existing code at the gateway (30 seconds)

The gateway speaks the OpenAI chat-completions API. Change the base URL and add two headers.
Your agents never hold a real OpenAI key: the gateway uses its own, so `api_key` below is a
placeholder that the SDKs require but the gateway ignores.

### OpenAI Python SDK

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url=f"{os.environ['GATEWAY_URL']}/v1",
    api_key="gateway-managed",
    default_headers={
        "X-Agent-ID": os.environ["AGENT_ID"],
        "X-Agent-Key": os.environ["AGENT_KEY"],
    },
    max_retries=0,  # a block is a verdict, not a glitch (see "Do not retry blocked requests")
)

resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Summarise our refund policy in one sentence."}],
)
print(resp.choices[0].message.content)
```

### LangChain

```python
import os
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="gpt-4o-mini",
    base_url=f"{os.environ['GATEWAY_URL']}/v1",
    api_key="gateway-managed",
    default_headers={"X-Agent-ID": os.environ["AGENT_ID"], "X-Agent-Key": os.environ["AGENT_KEY"]},
    max_retries=0,
)
print(llm.invoke("Say hello in five words.").content)
```

### CrewAI

```python
import os
from crewai import LLM

llm = LLM(
    model="openai/gpt-4o-mini",
    base_url=f"{os.environ['GATEWAY_URL']}/v1",
    api_key="gateway-managed",
    extra_headers={"X-Agent-ID": os.environ["AGENT_ID"], "X-Agent-Key": os.environ["AGENT_KEY"]},
)
# agent = Agent(role="...", goal="...", backstory="...", llm=llm)
```

### What a block looks like in the OpenAI SDK

Blocks arrive as ordinary API errors with a machine-readable `code`:

```python
import openai

try:
    resp = client.chat.completions.create(model="gpt-4o-mini", messages=messages)
except openai.APIStatusError as e:
    print(e.status_code, e.code, e.message)   # e.g. 403 PII_POLICY_VIOLATION ...
```

### Do not retry blocked requests

A block is a decision, not a transient failure. The OpenAI SDK retries HTTP 429 by default, which is
why the examples set `max_retries=0`. Re-sending an identical request that tripped the loop breaker
only extends the block. Handle the error instead (table below).

## 2. Use the Trusted Agent SDK (recommended)

```bash
pip install ./sdk          # from the sdk/ directory shipped with this kit
```

```python
from agent_trust import TrustedAgentClient

with TrustedAgentClient(GATEWAY_URL, AGENT_ID, AGENT_KEY) as client:
    reply = client.chat_completions(
        "gpt-4o-mini",
        [{"role": "user", "content": "Hello"}],
        temperature=0.2,
    )
    print(reply["choices"][0]["message"]["content"])
```

A complete example with error handling is in `examples/quickstart_agent.py`:

```bash
export GATEWAY_URL=https://gateway.example.com AGENT_ID=stripe-billing AGENT_KEY=sk-agent-...
python examples/quickstart_agent.py                  # one normal call
python examples/quickstart_agent.py --demo-controls  # trips the PII, model and loop guardrails on purpose
```

| Exception | Gateway response | Meaning | What your agent should do |
|---|---|---|---|
| `LoopBreakerError` | 429 `LOOP_CIRCUIT_BREAKER_TRIGGERED` | The identical request was sent more than 5 times in 30 s | Stop looping. Wait `e.retry_after` seconds and change the request or state. |
| `BudgetExceededError` | 402 `DAILY_BUDGET_EXCEEDED` | Daily USD budget used up (resets 00:00 UTC) | Halt, alert the agent's owner, ask your admin to raise the budget. |
| `PolicyViolationError` | 403 `PII_POLICY_VIOLATION` or `MODEL_NOT_ALLOWED` | Prompt contains a card number, US SSN or secret key; or the model is not approved for this agent | Remove the sensitive data or use an approved model. Do not resend unchanged. |
| `AuthenticationError` | 401 `INVALID_AGENT_CREDENTIALS` | Wrong, missing or unknown ID/key | Fail fast. Check the credentials. |
| `GatewayConnectionError` | none | Network failure or timeout | Retry with backoff. |
| `AgentTrustError` (base) | any other status | Everything else | Log `e.code` and `e.message`. |

All exceptions expose `.status_code`, `.code`, `.message` and `.body`.

## 3. Prove it to your CISO and CFO

### The dashboard

Open `https://gateway.example.com/dashboard` and enter the admin key. You get total requests,
allowed vs blocked, blocks by reason (PII, loops, budget, bad credentials), total spend, the 15
most recent audit entries, and a **Verify Cryptographic Chain** button.

### What the audit ledger records

One row per gateway decision: request ID, UTC timestamp, agent ID, model, `ALLOWED` or `BLOCKED`,
a reason code, cost in USD, and two hashes. **It never stores prompts or responses.**

### How tampering is detected

Each row's hash is `SHA-256(previous hash + the row)`. Verification re-hashes the entire ledger,
so editing, deleting or inserting any row is detected. It also compares the newest row with an
independent copy of the head hash held in Redis, which catches deletion of the most recent rows.

```bash
curl -s https://gateway.example.com/v1/audit/verify -H "X-Admin-Key: $ADMIN_API_KEY"
```

| Response | Meaning |
|---|---|
| `"valid": true, "head_anchor": "verified"` | Chain intact and matches the independent anchor |
| `"valid": true, "head_anchor": "redis_behind"` | Intact; the anchor lags by a few rows (benign) |
| `"valid": true, "head_anchor": "absent"` or `"unavailable"` | Chain intact, but the truncation check could not run. Investigate Redis. |
| `"valid": false, "code": "ENTRY_HASH_MISMATCH"` | A record was altered |
| `"valid": false, "code": "PREV_HASH_MISMATCH"` | A record was deleted, inserted or reordered |
| `"valid": false, "code": "LEDGER_TRUNCATION_DETECTED"` | The newest records were deleted |

**Recommended control:** record the verification result daily to storage your database
administrators cannot modify (a write-once bucket or your SIEM). This closes the one gap a hash
chain cannot: someone with full database and Redis access rewriting history.

```bash
curl -s https://gateway.example.com/v1/audit/verify -H "X-Admin-Key: $ADMIN_API_KEY" \
  | jq -c '{checked_at: (now|todate), valid, entries_checked, head_hash}' >> audit-attestations.jsonl
```

### Evidence queries (PostgreSQL, read-only)

CFO, spend per agent per day:

```sql
SELECT agent_id,
       substr(timestamp, 1, 10) AS day,
       round(sum(cost_usd)::numeric, 4) AS usd,
       count(*) AS requests
FROM audit_ledger
WHERE action = 'ALLOWED'
GROUP BY 1, 2
ORDER BY 2 DESC, 3 DESC;
```

CISO, what was blocked and why:

```sql
SELECT reason_code, count(*) AS blocks
FROM audit_ledger
WHERE action = 'BLOCKED'
GROUP BY 1
ORDER BY 2 DESC;
```

Run the verify call first: the queries are only as trustworthy as the chain they read from.

## Troubleshooting

| HTTP | Code | Cause | Fix |
|---|---|---|---|
| 400 | `INVALID_AGENT_ID` | ID is not 3-64 letters, digits, `_`, `-` | Fix the `X-Agent-ID` header |
| 401 | `INVALID_AGENT_CREDENTIALS` | Wrong key, or unknown agent | Check ID and key. If the key is lost, ask your admin to revoke the agent and register a new one. |
| 402 | `DAILY_BUDGET_EXCEEDED` | Daily budget used up | Wait for 00:00 UTC or ask for a higher budget |
| 403 | `AGENT_REVOKED` | Your admin revoked this agent | Ask your admin to reactivate it |
| 403 | `MODEL_NOT_ALLOWED` | Model not on your agent's list | Use an approved model, or ask your admin to add it |
| 403 | `PII_POLICY_VIOLATION` | Card number, US SSN, or `sk-`/`AKIA` key in the prompt | Strip it before sending |
| 413 | `PAYLOAD_TOO_LARGE` | Request body over 5 MB | Send less context |
| 429 | `LOOP_CIRCUIT_BREAKER_TRIGGERED` | Same request more than 5 times in 30 s | Fix the loop; wait for `Retry-After` |
| 503 | `FINOPS_UNAVAILABLE` / `REGISTRY_UNAVAILABLE` | A gateway dependency is down | Retry with backoff; contact your admin |

In this SDK version a revoked agent (403 `AGENT_REVOKED`) surfaces as `APIStatusError` with
`e.code == "AGENT_REVOKED"`.

## Pilot notes

- Streaming (`stream=True`) works through the gateway when using the OpenAI SDK, but streamed calls
  are not yet counted against the daily budget. `TrustedAgentClient` does not support streaming yet.
- Prompts are forwarded to OpenAI after the gateway's checks pass. Only decision metadata is stored
  in the audit ledger.
- The daily budget is per agent and resets at 00:00 UTC.