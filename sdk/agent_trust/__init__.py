"""agent_trust: drop-in Python client for the Agent Trust & FinOps Gateway.

    from agent_trust import (
        TrustedAgentClient, LoopBreakerError, BudgetExceededError, PolicyViolationError,
    )

    client = TrustedAgentClient(
        "http://localhost:8000", agent_id="agent-test-001", agent_key="sk-agent-secret-001"
    )
    try:
        reply = client.chat_completions("gpt-4o-mini", [{"role": "user", "content": "hi"}])
    except LoopBreakerError as e:
        ...  # stop and back off: e.retry_after seconds
    except BudgetExceededError:
        ...  # daily budget spent
    except PolicyViolationError as e:
        ...  # e.code is "PII_POLICY_VIOLATION" or "MODEL_NOT_ALLOWED"
"""

from .client import (
    SDK_VERSION,
    AgentTrustError,
    APIStatusError,
    AuthenticationError,
    BudgetExceededError,
    GatewayConnectionError,
    LoopBreakerError,
    PolicyViolationError,
    TrustedAgentClient,
)

__version__ = SDK_VERSION

__all__ = [
    "TrustedAgentClient",
    "AgentTrustError",
    "AuthenticationError",
    "PolicyViolationError",
    "BudgetExceededError",
    "LoopBreakerError",
    "APIStatusError",
    "GatewayConnectionError",
    "__version__",
]