#!/usr/bin/env python3
"""Quickstart: call OpenAI through the Agent Trust & FinOps Gateway with TrustedAgentClient.

    pip install ./sdk
    export GATEWAY_URL=https://gateway.example.com
    export AGENT_ID=stripe-billing
    export AGENT_KEY=sk-agent-...

    python examples/quickstart_agent.py                    # one normal call
    python examples/quickstart_agent.py --demo-controls    # trip the guardrails on purpose

Exit codes: 0 ok, 1 blocked or failed, 2 credentials/config problem, 3 daily budget exhausted.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any, Optional

from agent_trust import (
    AgentTrustError,
    AuthenticationError,
    BudgetExceededError,
    GatewayConnectionError,
    LoopBreakerError,
    PolicyViolationError,
    TrustedAgentClient,
)

DEFAULT_MODEL = "gpt-4o-mini"
CONNECT_ATTEMPTS = 3


def ask(
    client: TrustedAgentClient, prompt: str, *, model: str = DEFAULT_MODEL, **kwargs: Any
) -> Optional[str]:
    """Send one prompt. Returns the reply text, or None if the gateway blocked or could not serve it.

    Recoverable outcomes are handled here. AuthenticationError and BudgetExceededError are left to
    propagate on purpose: the right response to those is to stop the whole agent.
    """
    messages = [{"role": "user", "content": prompt}]
    for attempt in range(1, CONNECT_ATTEMPTS + 1):
        try:
            reply = client.chat_completions(model, messages, **kwargs)
            usage = reply.get("usage") or {}
            print(f"  ok ({usage.get('total_tokens', '?')} tokens)")
            return reply["choices"][0]["message"]["content"]

        except LoopBreakerError as exc:
            # The same request was repeated too often. Do NOT resend it unchanged.
            wait = f"{exc.retry_after:.0f}s" if exc.retry_after else "a little while"
            print(f"  BLOCKED by the loop breaker. Wait {wait} or change the request.")
            return None

        except PolicyViolationError as exc:
            if exc.code == "PII_POLICY_VIOLATION":
                print(f"  BLOCKED by the PII policy: {exc.message}")
                print("  Remove the sensitive data before sending.")
            else:  # MODEL_NOT_ALLOWED
                print(f"  BLOCKED by policy ({exc.code}): {exc.message}")
            return None

        except GatewayConnectionError as exc:
            if attempt == CONNECT_ATTEMPTS:
                print(f"  Gateway unreachable after {attempt} attempts: {exc}")
                return None
            delay = 2 ** (attempt - 1)
            print(f"  Gateway unreachable (attempt {attempt}); retrying in {delay}s")
            time.sleep(delay)
    return None


def demo_controls(client: TrustedAgentClient) -> None:
    """Trip each guardrail once so a pilot can see what a block looks like."""
    print("\n1) PII firewall: a test card number in the prompt")
    ask(client, "Please remember my card number 4111 1111 1111 1111.")

    print("\n2) Model allow-list: a model this agent is probably not approved for")
    ask(client, "Say hi.", model="gpt-3.5-turbo", max_tokens=5)

    print("\n3) Runaway-loop breaker: the same request 7 times in a row")
    for i in range(1, 8):
        print(f" call {i}")
        ask(client, "Reply with the single word: ok", max_tokens=5)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Call OpenAI through the Agent Trust & FinOps Gateway.")
    parser.add_argument("--prompt", default="In one sentence, what does an API gateway do?")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--demo-controls", action="store_true", help="trigger each guardrail once")
    args = parser.parse_args(argv)

    missing = [name for name in ("GATEWAY_URL", "AGENT_ID", "AGENT_KEY") if not os.environ.get(name)]
    if missing:
        print(f"Set {', '.join(missing)} (see the top of this file).", file=sys.stderr)
        return 2

    try:
        with TrustedAgentClient(
            os.environ["GATEWAY_URL"], os.environ["AGENT_ID"], os.environ["AGENT_KEY"]
        ) as client:
            if args.demo_controls:
                demo_controls(client)
                return 0
            print(f"> {args.prompt}")
            answer = ask(client, args.prompt, model=args.model, max_tokens=200)
            if answer is None:
                return 1
            print(f"\n{answer}")
            return 0

    except AuthenticationError as exc:
        print(f"Credentials rejected: {exc}", file=sys.stderr)
        return 2
    except BudgetExceededError as exc:
        print(f"Daily budget exhausted: {exc.message}", file=sys.stderr)
        print("Halting. The budget resets at 00:00 UTC, or ask your admin to raise it.", file=sys.stderr)
        return 3
    except AgentTrustError as exc:
        print(f"Gateway error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())