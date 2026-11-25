
import os

import httpx
import pytest
import pytest_asyncio

# Set configuration before importing the application.
os.environ.setdefault("OPENAI_API_KEY", "test-openai-api-key")

from app.core.config import get_settings
from app.main import create_app


@pytest_asyncio.fixture
async def gateway_client(monkeypatch):
    """
    Creates a real FastAPI application with a mocked OpenAI upstream.
    No external network requests are made.
    """

    monkeypatch.setenv(
        "OPENAI_API_KEY",
        "test-openai-api-key"
    )

    get_settings.cache_clear()

    app = create_app()

    upstream_responses = []
    upstream_requests = []

    def mock_openai(request: httpx.Request):
        upstream_requests.append(request)

        if not upstream_responses:
            raise AssertionError("Unexpected upstream request")

        response = upstream_responses.pop(0)

        if isinstance(response, Exception):
            raise response

        return response

    transport = httpx.MockTransport(mock_openai)

    async with app.router.lifespan_context(app):

        # Replace the production HTTP client with our mock.
        await app.state.http_client.aclose()

        app.state.http_client = httpx.AsyncClient(
            base_url="https://api.openai.com/v1/",
            transport=transport,
            timeout=10.0,
        )

        test_transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(
            transport=test_transport,
            base_url="http://testserver",
        ) as client:

            yield client, upstream_responses, upstream_requests

        await app.state.http_client.aclose()

    get_settings.cache_clear()


@pytest.mark.asyncio
async def test_missing_agent_id_returns_401(gateway_client):
    """
    Requests without X-Agent-ID must be rejected.
    """

    client, responses, requests = gateway_client

    response = await client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Hello"}
            ],
        },
    )

    assert response.status_code == 401

    body = response.json()

    assert body["error"]["type"] == "authentication_error"
    assert body["error"]["code"] == "missing_agent_id"

    # The gateway must reject before contacting OpenAI.
    assert len(requests) == 0


@pytest.mark.asyncio
async def test_successful_openai_request_forwarding(gateway_client):
    """
    Valid requests must be forwarded and return the upstream response.
    """

    client, responses, requests = gateway_client

    mocked_openai_response = {
        "id": "chatcmpl-test123",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Hello from mocked OpenAI!"
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 8,
            "total_tokens": 18,
        },
    }

    responses.append(
        httpx.Response(
            status_code=200,
            json=mocked_openai_response,
            headers={
                "content-type": "application/json"
            },
        )
    )

    response = await client.post(
        "/v1/chat/completions",
        headers={
            "X-Agent-ID": "agent-test-001"
        },
        json={
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Hello"}
            ],
        },
    )

    assert response.status_code == 200

    assert response.json() == mocked_openai_response

    # Confirm the gateway contacted the mocked upstream.
    assert len(requests) == 1

    upstream_request = requests[0]

    assert upstream_request.method == "POST"

    assert str(upstream_request.url).endswith(
        "/v1/chat/completions"
    )

    # Verify that the gateway uses its configured API key.
    assert upstream_request.headers["Authorization"] == (
        "Bearer test-openai-api-key"
    )


@pytest.mark.asyncio
async def test_upstream_timeout_returns_504(gateway_client):
    """
    An upstream timeout must produce a controlled gateway error.
    """

    client, responses, requests = gateway_client

    responses.append(
        httpx.ReadTimeout(
            "OpenAI request timed out"
        )
    )

    response = await client.post(
        "/v1/chat/completions",
        headers={
            "X-Agent-ID": "agent-test-001"
        },
        json={
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Hello"}
            ],
        },
    )

    assert response.status_code == 504

    body = response.json()

    assert body["error"]["type"] == "upstream_error"
    assert body["error"]["code"] == "upstream_timeout"

    assert len(requests) == 1


@pytest.mark.asyncio
async def test_upstream_500_is_forwarded_without_gateway_crash(
    gateway_client
):
    """
    Upstream HTTP 500 responses should be passed through safely.
    The gateway process must remain operational.
    """

    client, responses, requests = gateway_client

    responses.append(
        httpx.Response(
            status_code=500,
            json={
                "error": {
                    "message": "Internal server error",
                    "type": "server_error",
                }
            },
        )
    )

    response = await client.post(
        "/v1/chat/completions",
        headers={
            "X-Agent-ID": "agent-test-001"
        },
        json={
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Hello"}
            ],
        },
    )

    assert response.status_code == 500

    assert response.json()["error"]["type"] == "server_error"

    assert len(requests) == 1

    # Verify that the application remains operational.
    health_response = await client.get("/health")

    assert health_response.status_code == 200
    assert health_response.json() == {"status": "ok"}
