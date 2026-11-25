# agent-trust-gateway
Enterprise AI Agent Trust, Identity, and FinOps Gateway
# AI Agent Trust & FinOps Gateway: Module 1 (Core Proxy Interceptor) v0.1

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # then set OPENAI_API_KEY
uvicorn app.main:app --reload --port 8000
```

## Try it

```bash
# 401: missing X-Agent-ID
curl -i http://localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'

# 200: proxied to OpenAI
curl -s http://localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-Agent-ID: support-bot-01" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'
```

Each proxied call prints one JSON log line to stdout:

```json
{"timestamp": "...", "level": "INFO", "logger": "gateway.proxy", "message": "llm_proxy_request", "event": "llm_proxy_request", "request_id": "...", "agent_id": "support-bot-01", "model": "gpt-4o-mini", "stream": false, "status_code": 200, "latency_ms": 812.4, "prompt_tokens": 9, "completion_tokens": 12, "total_tokens": 21}
```

Existing OpenAI SDK clients can point at the gateway with
`base_url="http://localhost:8000/v1"` and `default_headers={"X-Agent-ID": "..."}`.