# 🛡️ AegisAgent — Financial & Security Firewall for Autonomous AI Agents

**Stop runaway LLM loops, enforce per-agent daily dollar budgets, block PII/secret leaks in real time, and generate tamper-evident SHA-256 compliance logs—in 2 lines of Python.**

* **⚡ Live Interactive Sandbox (\$0.50 Free Test Key in 1 Click):** [https://agent-trust-gateway.onrender.com/](https://agent-trust-gateway.onrender.com/)
* **🎛️ CISO / CFO Control Plane:** [https://agent-trust-gateway.onrender.com/dashboard](https://agent-trust-gateway.onrender.com/dashboard)
* **🎥 40-Second Live Walkthrough:** [Watch Video Demo](https://drive.google.com/file/d/1BxV6SD2PBfRRwTgIggoKW5OG57j1Meb4/view?usp=sharing)

---

## Why AegisAgent?

When autonomous multi-step agents run in production, three failure modes break budgets and compliance:
1. **Infinite Retry Loops:** A stuck agent can burn hundreds of dollars in minutes. AegisAgent kills duplicate/looping prompts in **<5ms via Redis** (`429 LOOP_CIRCUIT_BREAKER_TRIGGERED`).
2. **Unbounded Token Spend:** Finance teams need hard per-agent limits, not post-hoc alerts. AegisAgent meters every request and enforces **hard daily USD budgets per agent** (`402 DAILY_BUDGET_EXCEEDED`).
3. **PII Leakage & Unverifiable Logs:** AegisAgent blocks credit cards, SSNs, and AWS/OpenAI keys before prompts reach upstream LLMs (`403 PII_POLICY_VIOLATION`) and writes every decision to a **Redis-anchored SHA-256 hash-chained audit ledger**.

---

## 60-Second Quickstart

1. Grab a free `$0.50`-capped test key in 1 click on the [Live Storefront](https://agent-trust-gateway.onrender.com/).
2. Point your agent at the gateway in **2 lines of Python**:

```python
from agent_trust import TrustedAgentClient

client = TrustedAgentClient("https://agent-trust-gateway.onrender.com", "YOUR_AGENT_ID", "YOUR_AGENT_KEY")
reply = client.chat_completions("gpt-4o-mini", [{"role": "user", "content": "Summarise this invoice."}])
```

*(Using the standard OpenAI Python SDK or LangChain? Simply set `base_url="https://agent-trust-gateway.onrender.com/v1"` and pass `X-Agent-Id` + `Authorization: Bearer <AGENT_KEY>`).*

---

## Self-Hosting (Docker / Render / Railway)

```bash
git clone https://github.com/tumi997/agent-trust-gateway.git
cd agent-trust-gateway
cp .env.example .env
# Set OPENAI_API_KEY, DATABASE_URL (PostgreSQL/SQLite), REDIS_URL, and ADMIN_API_KEY
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Run Test Suite (63 Passing Tests)
```bash
pytest
```
